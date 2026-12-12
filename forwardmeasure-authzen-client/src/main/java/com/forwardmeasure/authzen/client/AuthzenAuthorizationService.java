/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements. See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.forwardmeasure.authzen.client;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.forwardmeasure.authzen.Action;
import com.forwardmeasure.authzen.ActiveOrganization;
import com.forwardmeasure.authzen.AuthorizationDecision;
import com.forwardmeasure.authzen.AuthorizationRequest;
import com.forwardmeasure.authzen.AuthorizationResource;
import com.forwardmeasure.authzen.AuthorizationService;
import com.forwardmeasure.authzen.AuthorizationUnavailableException;
import com.forwardmeasure.platform.typeddata.PassThrough;
import java.io.IOException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Fail-closed Keycloak 26.7 AuthZEN Evaluation/Evaluations adapter. Ported from
 * forwardmeasure-openworkflow's real {@code AuthzenAuthorizationService} - same wire shapes, same
 * caching, same tenant-mismatch guard, same fail-closed-on-anything-but-a-clean-200 behavior. One
 * necessary change: the origin calls {@code request.resolvedActionScope()} (an
 * openworkflow-specific method that suffixes a Human Task disposition code onto the action scope);
 * the shared {@link AuthorizationRequest} here has no such method - {@code action} is a real, typed
 * {@link Action}, per that type's own javadoc - so this class calls {@code
 * request.action().scope()} to get the real wire string. Any product needing scope-resolution logic
 * beyond a plain enum constant (fowf's own Human Task case included) supplies its own small {@code
 * Action} implementation for that one case before constructing the request, not a raw string this
 * shared client would have no way to validate.
 */
public final class AuthzenAuthorizationService implements AuthorizationService {
  private static final System.Logger LOG =
      System.getLogger(AuthzenAuthorizationService.class.getName());

  private final HttpClient client;
  private final ObjectMapper mapper;
  private final BearerTokenSupplier tokenSupplier;
  private final AuthzenConfiguration configuration;
  private final Clock clock;
  private final ConcurrentHashMap<CacheKey, CachedDecision> cache = new ConcurrentHashMap<>();

  public AuthzenAuthorizationService(
      HttpClient client,
      ObjectMapper mapper,
      BearerTokenSupplier tokenSupplier,
      AuthzenConfiguration configuration) {
    this(client, mapper, tokenSupplier, configuration, Clock.systemUTC());
  }

  AuthzenAuthorizationService(
      HttpClient client,
      ObjectMapper mapper,
      BearerTokenSupplier tokenSupplier,
      AuthzenConfiguration configuration,
      Clock clock) {
    this.client = Objects.requireNonNull(client, "client");
    this.mapper = Objects.requireNonNull(mapper, "mapper");
    this.tokenSupplier = Objects.requireNonNull(tokenSupplier, "tokenSupplier");
    this.configuration = Objects.requireNonNull(configuration, "configuration");
    this.clock = Objects.requireNonNull(clock, "clock");
  }

  /** The HTTP client the decisions are asked through. */
  HttpClient httpClient() {
    return client;
  }

  @Override
  public AuthorizationDecision evaluate(AuthorizationRequest request) {
    Objects.requireNonNull(request, "request");
    CacheKey key = CacheKey.from(request, configuration.policyVersion());
    CachedDecision cached = cache.get(key);
    Instant now = clock.instant();
    if (cached != null && cached.expiresAt().isAfter(now)) {
      LOG.log(
          System.Logger.Level.INFO,
          () -> describe(request) + ": " + verdict(cached.permitted()) + " from the cache");
      return new AuthorizationDecision(
          cached.permitted(), request.correlationId(), Map.of("cache", true));
    }
    return decide(request, key, now);
  }

  /**
   * Asks the authorization server, never the cache: for a check whose answer must reflect the
   * grants at this moment, such as the two checks that bracket a read's consistent snapshot. The
   * fresh decision also replaces any cached one, so later cached checks see it.
   */
  @Override
  public AuthorizationDecision evaluateFresh(AuthorizationRequest request) {
    Objects.requireNonNull(request, "request");
    return decide(request, CacheKey.from(request, configuration.policyVersion()), clock.instant());
  }

  private AuthorizationDecision decide(AuthorizationRequest request, CacheKey key, Instant now) {
    long started = System.nanoTime();
    String outcome = "not decided";
    try {
      JsonNode response =
          post(configuration.evaluationEndpoint(), request.correlationId(), body(request));
      boolean decision = requiredDecision(response);
      cache(key, decision, now);
      outcome = verdict(decision);
      return new AuthorizationDecision(
          decision, request.correlationId(), responseContext(response));
    } catch (RuntimeException | Error failure) {
      outcome = "not decided (" + failure.getMessage() + ")";
      throw failure;
    } finally {
      long millis = (System.nanoTime() - started) / 1_000_000;
      String decided = outcome;
      LOG.log(
          System.Logger.Level.INFO,
          () ->
              describe(request)
                  + ": "
                  + decided
                  + " by "
                  + configuration.evaluationEndpoint()
                  + " in "
                  + millis
                  + " ms");
    }
  }

  /** Who asks to do what to which resource, and the audit correlation id, for a log line. */
  private static String describe(AuthorizationRequest request) {
    return "Authorization of "
        + request.action().scope()
        + " on "
        + request.resource().type()
        + " "
        + request.resource().id()
        + (request.resource().properties().isEmpty() ? "" : " " + request.resource().properties())
        + " for actor "
        + request.organization().actorId()
        + " of tenant "
        + request.organization().tenantId()
        + " (correlation id "
        + request.correlationId()
        + ")";
  }

  private static String verdict(boolean permitted) {
    return permitted ? "permitted" : "denied";
  }

  @Override
  public List<AuthorizationDecision> evaluateBatch(List<AuthorizationRequest> requests) {
    List<AuthorizationRequest> immutable = List.copyOf(requests);
    if (immutable.isEmpty()) {
      return List.of();
    }
    AuthorizationRequest first = immutable.getFirst();
    for (AuthorizationRequest request : immutable) {
      if (!request.organization().equals(first.organization())
          || !request.correlationId().equals(first.correlationId())) {
        throw new IllegalArgumentException(
            "A batch must use one active Organization and one audit correlation ID");
      }
    }
    Map<String, Object> payload = new LinkedHashMap<>();
    payload.put("subject", subject(first.organization()));
    payload.put("options", Map.of("evaluations_semantic", "execute_all"));
    payload.put("evaluations", immutable.stream().map(this::evaluationItem).toList());
    long started = System.nanoTime();
    JsonNode response =
        post(configuration.evaluationsEndpoint(), first.correlationId(), payload)
            .get("evaluations");
    long millis = (System.nanoTime() - started) / 1_000_000;
    LOG.log(
        System.Logger.Level.INFO,
        () ->
            "Authorization of "
                + immutable.size()
                + " requests in one batch for actor "
                + first.organization().actorId()
                + " of tenant "
                + first.organization().tenantId()
                + " (correlation id "
                + first.correlationId()
                + "): answered by "
                + configuration.evaluationsEndpoint()
                + " in "
                + millis
                + " ms");
    if (response == null || !response.isArray() || response.size() != immutable.size()) {
      throw unavailable("AuthZEN batch response did not contain one decision per request", null);
    }
    List<AuthorizationDecision> decisions = new ArrayList<>(immutable.size());
    for (int index = 0; index < immutable.size(); index++) {
      JsonNode item = response.get(index);
      decisions.add(
          new AuthorizationDecision(
              requiredDecision(item), immutable.get(index).correlationId(), responseContext(item)));
    }
    return List.copyOf(decisions);
  }

  private JsonNode post(java.net.URI endpoint, UUID correlationId, Object payload) {
    long started = System.nanoTime();
    String token = tokenSupplier.bearerToken();
    long tokenMillis = (System.nanoTime() - started) / 1_000_000;
    LOG.log(
        System.Logger.Level.DEBUG,
        () ->
            "AuthZEN service token for correlation id "
                + correlationId
                + " in "
                + tokenMillis
                + " ms");
    if (token == null || token.isBlank()) {
      throw unavailable("AuthZEN bearer token is missing", null);
    }
    try {
      String requestBody = mapper.writeValueAsString(payload);
      HttpRequest request =
          HttpRequest.newBuilder(endpoint)
              .timeout(configuration.requestTimeout())
              .header("Authorization", "Bearer " + token)
              .header("Content-Type", "application/json")
              .header("X-Request-ID", correlationId.toString())
              .POST(HttpRequest.BodyPublishers.ofString(requestBody))
              .build();
      HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
      if (response.statusCode() != 200) {
        throw unavailable("AuthZEN rejected evaluation with HTTP " + response.statusCode(), null);
      }
      String echoed = response.headers().firstValue("X-Request-ID").orElse("");
      if (!correlationId.toString().equalsIgnoreCase(echoed)) {
        throw unavailable("AuthZEN did not preserve audit correlation", null);
      }
      return mapper.readTree(response.body());
    } catch (JsonProcessingException exception) {
      throw unavailable("AuthZEN returned unusable JSON", exception);
    } catch (IOException exception) {
      throw unavailable("AuthZEN is unavailable", exception);
    } catch (InterruptedException exception) {
      Thread.currentThread().interrupt();
      throw unavailable("AuthZEN evaluation was interrupted", exception);
    }
  }

  private Map<String, Object> body(AuthorizationRequest request) {
    Map<String, Object> payload = new LinkedHashMap<>(evaluationItem(request));
    payload.put("subject", subject(request.organization()));
    return payload;
  }

  private Map<String, Object> evaluationItem(AuthorizationRequest request) {
    Map<String, Object> context = new LinkedHashMap<>(request.context());
    context.put("active_organization_id", request.organization().organizationId());
    context.put("tenant_id", request.organization().tenantId().toString());
    context.put("policy_version", configuration.policyVersion());
    Map<String, Object> resourceProperties = new LinkedHashMap<>(request.resource().properties());
    Object requestedTenant =
        resourceProperties.putIfAbsent("tenant_id", request.organization().tenantId().toString());
    if (requestedTenant != null
        && !request.organization().tenantId().toString().equals(requestedTenant.toString())) {
      return Map.of(
          "resource", Map.of("type", request.resource().type(), "id", "tenant-mismatch"),
          "action", Map.of("name", "tenant:mismatch"),
          "context", Map.copyOf(context));
    }
    return Map.of(
        "resource",
        Map.of(
            "type", request.resource().type(),
            "id", request.resource().id(),
            "properties", Map.copyOf(resourceProperties)),
        "action",
        Map.of("name", request.action().scope()),
        "context",
        Map.copyOf(context));
  }

  private static Map<String, Object> subject(ActiveOrganization organization) {
    List<String> roles = organization.organizationRoles().stream().sorted().toList();
    return Map.of(
        "type",
        "user",
        "id",
        organization.actorId(),
        "properties",
        Map.of(
            "organization_id",
            organization.organizationId(),
            "active_organization_id",
            organization.organizationId(),
            "tenant_id",
            organization.tenantId().toString(),
            "organization_roles",
            roles,
            "roles",
            roles));
  }

  private boolean requiredDecision(JsonNode node) {
    JsonNode decision = node == null ? null : node.get("decision");
    if (decision == null || !decision.isBoolean()) {
      throw unavailable("AuthZEN response has no boolean decision", null);
    }
    return decision.booleanValue();
  }

  @SuppressWarnings("unchecked")
  private Map<String, Object> responseContext(JsonNode node) {
    JsonNode context = node == null ? null : node.get("context");
    return context == null || !context.isObject()
        ? Map.of()
        : mapper.convertValue(context, Map.class);
  }

  private void cache(CacheKey key, boolean permitted, Instant now) {
    if (cache.size() >= configuration.maximumCacheEntries()) {
      cache.entrySet().removeIf(entry -> !entry.getValue().expiresAt().isAfter(now));
      if (cache.size() >= configuration.maximumCacheEntries()) {
        cache.clear();
      }
    }
    cache.put(key, new CachedDecision(permitted, now.plus(configuration.decisionTtl())));
  }

  private static AuthorizationUnavailableException unavailable(String message, Throwable cause) {
    return cause == null
        ? new AuthorizationUnavailableException(message)
        : new AuthorizationUnavailableException(message, cause);
  }

  private record CachedDecision(boolean permitted, Instant expiresAt) {}

  private record CacheKey(
      ActiveOrganization organization,
      AuthorizationResource resource,
      Action action,
      @PassThrough(
              "The complete product-specific evaluation context participates in cache equality")
          Map<String, Object> context,
      String policyVersion) {
    static CacheKey from(AuthorizationRequest request, String policyVersion) {
      return new CacheKey(
          request.organization(),
          request.resource(),
          request.action(),
          request.context(),
          policyVersion);
    }
  }
}
