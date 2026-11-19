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
package com.forwardmeasure.authzen.credential.pdp.micronaut;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.forwardmeasure.authzen.credential.api.model.CredentialUseEvaluations;
import io.micronaut.context.annotation.Property;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;

/**
 * The Micronaut host of the credential-use PDP (container-free, but it boots Micronaut): it starts
 * only with its policies loaded, and refuses an unauthenticated question. The decisions themselves
 * are the shared resource's, covered by CredentialUsePdpResourceTest.
 */
@MicronautTest
@Property(
    name = "micronaut.security.token.jwt.signatures.jwks.keycloak.url",
    value = "https://example-issuer.test.invalid/certs")
@Property(
    name = "micronaut.security.token.jwt.claims-validators.issuer",
    value = "https://example-issuer.test.invalid/realms/test")
@Property(
    name = "micronaut.security.token.jwt.claims-validators.audience",
    value = "authzen-credential-pdp")
@Property(
    name = "forwardmeasure.authzen.credential-pdp.bundles",
    value =
        "entity-intelligence=entity-intelligence,indexical=indexical,selfsame=selfsame,"
            + "nexograph=nexograph,agent-ensemble=agent-ensemble,decision-engine=decision-engine,"
            + "platform=platform")
class CredentialPdpMicronautTest {
  @Inject
  @Client("/")
  HttpClient http;

  @Test
  void isHealthyWithItsPoliciesLoaded() {
    assertEquals(200, http.toBlocking().exchange(HttpRequest.GET("/health")).getStatus().getCode());
  }

  @Test
  void refusesAnUnauthenticatedQuestion() {
    var refused =
        assertThrows(
            HttpClientResponseException.class,
            () ->
                http.toBlocking()
                    .exchange(
                        HttpRequest.POST("/access/v1/evaluations", new CredentialUseEvaluations())
                            .header("X-Request-ID", "8d3f7c1e-1b2a-4c5d-9e8f-0a1b2c3d4e5f")));

    assertEquals(401, refused.getStatus().getCode());
  }
}
