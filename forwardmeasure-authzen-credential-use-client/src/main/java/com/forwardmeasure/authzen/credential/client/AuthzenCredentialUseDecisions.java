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
package com.forwardmeasure.authzen.credential.client;

import com.forwardmeasure.authzen.AuthorizationUnavailableException;
import com.forwardmeasure.authzen.credential.CredentialUseDecision;
import com.forwardmeasure.authzen.credential.CredentialUseDecisions;
import com.forwardmeasure.authzen.credential.CredentialUseQuestion;
import com.forwardmeasure.authzen.credential.client.api.AccessEvaluationApi;
import com.forwardmeasure.authzen.credential.wire.CredentialUseWire;
import com.forwardmeasure.authzen.credential.wire.CredentialUseWireMapper;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Credential-use decisions from the credential-use PDP over AuthZEN ({@code POST
 * /access/v1/evaluations}). Fails closed: anything but HTTP 200 with one well-formed decision per
 * question and the request's X-Request-ID echoed is {@link AuthorizationUnavailableException},
 * never a permit. The host supplies the generated API on an {@code ApiClient} with the PDP's base
 * URL and a bearer token supplier for its own client-credentials identity.
 */
public final class AuthzenCredentialUseDecisions implements CredentialUseDecisions {
  private static final Logger LOG = LoggerFactory.getLogger(AuthzenCredentialUseDecisions.class);
  private static final CredentialUseWireMapper MAPPER = CredentialUseWireMapper.INSTANCE;

  private final AccessEvaluationApi api;

  public AuthzenCredentialUseDecisions(AccessEvaluationApi api) {
    this.api = Objects.requireNonNull(api, "api");
  }

  @Override
  public List<CredentialUseDecision> decide(List<CredentialUseQuestion> questions) {
    List<CredentialUseQuestion> asked = List.copyOf(questions);
    if (asked.isEmpty()) return List.of();
    UUID correlationId = UUID.randomUUID();
    com.forwardmeasure.authzen.credential.api.model.CredentialUseDecisions answered;
    try {
      answered = api.evaluateCredentialUses(correlationId, CredentialUseWire.evaluations(asked));
    } catch (com.forwardmeasure.authzen.credential.client.ApiException refused) {
      LOG.warn(
          "Credential-use PDP answered request {} with HTTP {}; problem: {}",
          correlationId,
          refused.getCode(),
          refused.getResponseBody() == null || refused.getResponseBody().isBlank()
              ? "<empty>"
              : refused.getResponseBody().replaceAll("\\s+", " "));
      throw new AuthorizationUnavailableException(
          "Credential-use PDP refused request " + correlationId + " with HTTP " + refused.getCode(),
          refused);
    } catch (RuntimeException unreachable) {
      LOG.warn("Credential-use PDP request {} failed", correlationId, unreachable);
      throw new AuthorizationUnavailableException(
          "Credential-use PDP is unavailable for request " + correlationId, unreachable);
    }
    requireEcho(correlationId, api.getApiClient().getResponseHeaders());
    if (answered == null
        || answered.getEvaluations() == null
        || answered.getEvaluations().size() != asked.size())
      throw new AuthorizationUnavailableException(
          "Credential-use PDP did not answer one decision per question for request "
              + correlationId);
    List<CredentialUseDecision> decisions = new ArrayList<>(asked.size());
    for (var wire : answered.getEvaluations()) {
      if (wire == null
          || wire.getDecision() == null
          || wire.getContext() == null
          || wire.getContext().getReason() == null)
        throw new AuthorizationUnavailableException(
            "Credential-use PDP returned a decision without its boolean or reason for request "
                + correlationId);
      try {
        decisions.add(MAPPER.toDecision(wire));
      } catch (RuntimeException malformed) {
        LOG.warn(
            "Credential-use PDP returned a malformed decision for {}", correlationId, malformed);
        throw new AuthorizationUnavailableException(
            "Credential-use PDP returned a malformed decision for request " + correlationId,
            malformed);
      }
    }
    return List.copyOf(decisions);
  }

  private static void requireEcho(UUID correlationId, Map<String, List<String>> headers) {
    boolean echoed =
        headers != null
            && headers.entrySet().stream()
                .anyMatch(
                    header ->
                        header.getKey().equalsIgnoreCase("X-Request-ID")
                            && header.getValue().stream()
                                .anyMatch(
                                    value -> value.equalsIgnoreCase(correlationId.toString())));
    if (!echoed)
      throw new AuthorizationUnavailableException(
          "Credential-use PDP did not echo X-Request-ID " + correlationId);
  }
}
