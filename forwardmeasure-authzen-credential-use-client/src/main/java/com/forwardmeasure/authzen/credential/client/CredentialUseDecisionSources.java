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

import com.fasterxml.jackson.databind.ObjectMapper;
import com.forwardmeasure.authzen.client.OAuthClientCredentialsTokenSupplier;
import com.forwardmeasure.authzen.credential.CredentialUseDecisions;
import com.forwardmeasure.authzen.credential.CredentialUsePolicies;
import com.forwardmeasure.authzen.credential.client.api.AccessEvaluationApi;
import com.forwardmeasure.authzen.credential.client.api.CredentialUsePolicyApi;
import java.net.URI;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.Objects;

/**
 * The credential-use PDP as an enforcement point connects to it: its decisions and its approved
 * rules, both asked as the caller's own client-credentials identity, both failing closed. A
 * run-time enforcement point puts the decisions behind a {@link
 * com.forwardmeasure.authzen.credential.CachingCredentialUseDecisions} over these policies'
 * version.
 */
public final class CredentialUseDecisionSources {
  private CredentialUseDecisionSources() {}

  /**
   * The PDP's decisions, cached, and its approved policies.
   *
   * @param decisions the PDP's decisions, uncached
   * @param policies the PDP's approved rules and policy version, uncached
   */
  public record Remote(CredentialUseDecisions decisions, CredentialUsePolicies policies) {
    public Remote {
      Objects.requireNonNull(decisions, "decisions");
      Objects.requireNonNull(policies, "policies");
    }
  }

  /**
   * @param pdpUrl the PDP's base URL (its paths are /access/v1/... and /credential-use/v1/...)
   * @param issuer the caller's OpenID Connect issuer (its token endpoint is
   *     /protocol/openid-connect/token)
   * @param requestTimeout how long one PDP or token request may take
   */
  public static Remote remote(
      URI pdpUrl, URI issuer, String clientId, String clientSecret, Duration requestTimeout) {
    Objects.requireNonNull(pdpUrl, "credential-use PDP URL");
    Objects.requireNonNull(issuer, "credential-use PDP token issuer");
    if (clientId == null || clientId.isBlank() || clientSecret == null || clientSecret.isBlank())
      throw new IllegalArgumentException(
          "The credential-use PDP caller's credentials are required");
    Objects.requireNonNull(requestTimeout, "credential-use PDP request timeout");
    String base = issuer.toString().replaceAll("/+$", "");
    var tokens =
        new OAuthClientCredentialsTokenSupplier(
            HttpClient.newBuilder().connectTimeout(requestTimeout).build(),
            new ObjectMapper(),
            URI.create(base + "/protocol/openid-connect/token"),
            clientId,
            clientSecret,
            requestTimeout);
    var client = new ApiClient();
    client.setBasePath(pdpUrl.toString().replaceAll("/+$", ""));
    client.setConnectTimeout((int) requestTimeout.toMillis());
    client.setReadTimeout((int) requestTimeout.toMillis());
    client.setBearerToken(tokens::bearerToken);
    return new Remote(
        new AuthzenCredentialUseDecisions(new AccessEvaluationApi(client)),
        new AuthzenCredentialUsePolicies(new CredentialUsePolicyApi(client)));
  }
}
