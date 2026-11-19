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
import com.forwardmeasure.authzen.credential.CredentialUse;
import com.forwardmeasure.authzen.credential.CredentialUsePolicies;
import com.forwardmeasure.authzen.credential.client.api.CredentialUsePolicyApi;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The approved credential-use rules and policy version, read from the credential-use PDP ({@code
 * GET /credential-use/v1/...}). Fails closed: anything but a well-formed answer with the request's
 * X-Request-ID echoed (or a 404 for a workflow no policy governs) is {@link
 * AuthorizationUnavailableException}.
 */
public final class AuthzenCredentialUsePolicies implements CredentialUsePolicies {
  private static final Logger LOG = LoggerFactory.getLogger(AuthzenCredentialUsePolicies.class);

  private final CredentialUsePolicyApi api;

  public AuthzenCredentialUsePolicies(CredentialUsePolicyApi api) {
    this.api = Objects.requireNonNull(api, "api");
  }

  @Override
  public String version() {
    UUID correlationId = UUID.randomUUID();
    com.forwardmeasure.authzen.credential.api.model.CredentialUsePolicyVersion answered;
    try {
      answered = api.getCredentialUsePolicyVersion(correlationId);
    } catch (com.forwardmeasure.authzen.credential.client.ApiException refused) {
      throw refused(correlationId, "the policy version", refused);
    } catch (RuntimeException unreachable) {
      LOG.warn("Credential-use PDP policy-version request {} failed", correlationId, unreachable);
      throw new AuthorizationUnavailableException(
          "Credential-use PDP is unavailable for request " + correlationId, unreachable);
    }
    requireEcho(correlationId, api.getApiClient().getResponseHeaders());
    if (answered == null || answered.getPolicyVersion() == null)
      throw new AuthorizationUnavailableException(
          "Credential-use PDP answered no policy version for request " + correlationId);
    return answered.getPolicyVersion();
  }

  @Override
  public Optional<ApprovedPolicy> approved(String workflowName) {
    UUID correlationId = UUID.randomUUID();
    com.forwardmeasure.authzen.credential.api.model.ApprovedCredentialUsePolicy answered;
    try {
      answered = api.getApprovedCredentialUsePolicy(correlationId, workflowName);
    } catch (com.forwardmeasure.authzen.credential.client.ApiException refused) {
      if (refused.getCode() == 404) {
        LOG.info(
            "Credential-use PDP has no approved policy for {} (request {})",
            workflowName,
            correlationId);
        return Optional.empty();
      }
      throw refused(correlationId, "the approved policy of " + workflowName, refused);
    } catch (RuntimeException unreachable) {
      LOG.warn("Credential-use PDP policy request {} failed", correlationId, unreachable);
      throw new AuthorizationUnavailableException(
          "Credential-use PDP is unavailable for request " + correlationId, unreachable);
    }
    requireEcho(correlationId, api.getApiClient().getResponseHeaders());
    if (answered == null
        || !workflowName.equals(answered.getWorkflowName())
        || answered.getPolicyVersion() == null
        || answered.getRegenerate() == null
        || answered.getRules() == null)
      throw new AuthorizationUnavailableException(
          "Credential-use PDP answered a malformed policy of "
              + workflowName
              + " for request "
              + correlationId);
    List<ApprovedRule> rules = new ArrayList<>();
    try {
      for (var rule : answered.getRules())
        rules.add(
            new ApprovedRule(
                rule.getStepName(),
                rule.getCredential(),
                CredentialUse.valueOf(rule.getUse().name()),
                rule.getOperation().getBundle(),
                rule.getOperation().getDocument(),
                rule.getOperation().getOperationId()));
    } catch (RuntimeException malformed) {
      LOG.warn("Credential-use PDP returned a malformed rule for {}", correlationId, malformed);
      throw new AuthorizationUnavailableException(
          "Credential-use PDP returned a malformed rule for request " + correlationId, malformed);
    }
    return Optional.of(
        new ApprovedPolicy(
            workflowName, answered.getPolicyVersion(), answered.getRegenerate(), rules));
  }

  private static AuthorizationUnavailableException refused(
      UUID correlationId,
      String what,
      com.forwardmeasure.authzen.credential.client.ApiException refused) {
    LOG.warn(
        "Credential-use PDP answered request {} for {} with HTTP {}; problem: {}",
        correlationId,
        what,
        refused.getCode(),
        refused.getResponseBody() == null || refused.getResponseBody().isBlank()
            ? "<empty>"
            : refused.getResponseBody().replaceAll("\\s+", " "));
    return new AuthorizationUnavailableException(
        "Credential-use PDP refused request "
            + correlationId
            + " for "
            + what
            + " with HTTP "
            + refused.getCode(),
        refused);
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
