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
import com.forwardmeasure.authzen.credential.CachingCredentialUseDecisions;
import com.forwardmeasure.authzen.credential.CredentialUseDecisions;
import com.forwardmeasure.authzen.credential.client.api.AccessEvaluationApi;
import java.net.URI;
import java.net.http.HttpClient;
import java.time.Clock;
import java.time.Duration;
import java.util.Objects;

/**
 * The one way a caller (OpenWorkflow's definition management at publication, its operation adapters
 * at run time) gets credential-use decisions: from the credential-use PDP over AuthZEN, as its own
 * client-credentials identity, behind the fail-closed decision cache. Every argument is required
 * configuration: a missing one fails the caller's startup.
 */
public final class CredentialUseDecisionSources {
  private CredentialUseDecisionSources() {}

  /**
   * @param pdpUrl the PDP's base URL (its AuthZEN paths are /access/v1/...)
   * @param issuer the caller's OpenID Connect issuer (its token endpoint is
   *     /protocol/openid-connect/token)
   * @param requestTimeout how long one PDP or token request may take
   * @param decisionTtl how long one decision is used without asking again
   * @param maximumDecisions the most decisions the cache holds
   */
  public static CredentialUseDecisions remote(
      URI pdpUrl,
      URI issuer,
      String clientId,
      String clientSecret,
      Duration requestTimeout,
      Duration decisionTtl,
      int maximumDecisions) {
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
    return new CachingCredentialUseDecisions(
        new AuthzenCredentialUseDecisions(new AccessEvaluationApi(client)),
        decisionTtl,
        maximumDecisions,
        Clock.systemUTC());
  }
}
