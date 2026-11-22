/*
 * Licensed to the Apache Software Foundation (ASF) under one or more contributor license
 * agreements. See the NOTICE file distributed with this work for additional information regarding
 * copyright ownership. The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with the License. You may obtain a
 * copy of the License at https://www.apache.org/licenses/LICENSE-2.0 Unless required by applicable
 * law or agreed to in writing, software distributed under the License is distributed on an "AS IS"
 * BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License
 * for the specific language governing permissions and limitations under the License.
 */
package com.forwardmeasure.authzen.client;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.forwardmeasure.platform.retry.DependencyRetry;
import java.net.URI;
import java.time.Duration;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/**
 * Opening a connection to Keycloak takes the platform's connect timeout
 * (FORWARDMEASURE_DEPENDENCY_RETRY_CONNECT_TIMEOUT): not the decision's request timeout, not a
 * literal 10 seconds. No network is used.
 */
class AuthzenConnectTimeoutTest {
  private static final URI ISSUER = URI.create("http://127.0.0.1:1/realms/platform");
  private static final DependencyRetry SEVEN_SECONDS =
      DependencyRetry.fromEnvironment(Map.of(DependencyRetry.CONNECT_TIMEOUT, "PT7S"));

  @Test
  void theDecisionAdapterConnectsWithinThePlatformConnectTimeoutNotTheRequestTimeout() {
    var unset =
        (AuthzenAuthorizationService)
            AuthzenAuthorizationFactory.create(
                new ObjectMapper(),
                ISSUER,
                "client",
                "secret",
                Duration.ofSeconds(5),
                Duration.ofSeconds(1),
                1_000,
                "policy-v1");
    assertEquals(
        Optional.of(DependencyRetry.DEFAULT_CONNECT_TIMEOUT), unset.httpClient().connectTimeout());
    var set =
        (AuthzenAuthorizationService)
            AuthzenAuthorizationFactory.create(
                new ObjectMapper(),
                ISSUER,
                "client",
                "secret",
                Duration.ofSeconds(5),
                Duration.ofSeconds(1),
                1_000,
                "policy-v1",
                SEVEN_SECONDS);
    assertEquals(Optional.of(Duration.ofSeconds(7)), set.httpClient().connectTimeout());
  }

  @Test
  void tenantTokensConnectWithinThePlatformConnectTimeout() {
    URI token = URI.create("http://127.0.0.1:1/realms/platform/protocol/openid-connect/token");
    assertEquals(
        Optional.of(DependencyRetry.DEFAULT_CONNECT_TIMEOUT),
        new TenantClientCredentials(token, "client", "secret").httpClient().connectTimeout());
    assertEquals(
        Optional.of(Duration.ofSeconds(7)),
        new TenantClientCredentials(token, "client", "secret", SEVEN_SECONDS)
            .httpClient()
            .connectTimeout());
  }
}
