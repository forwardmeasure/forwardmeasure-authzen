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
package com.forwardmeasure.authzen.credential.pdp.spring;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.forwardmeasure.authzen.credential.api.model.CredentialUseEvaluations;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;

/**
 * The Spring host of the credential-use PDP (container-free, but it boots Spring): it starts only
 * with its policies loaded, and refuses an unauthenticated question. The decisions themselves are
 * the shared resource's, covered by CredentialUsePdpResourceTest.
 */
@SpringBootTest(
    webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = {
      "spring.security.oauth2.resourceserver.jwt.jwk-set-uri=https://example-issuer.test.invalid/certs",
      "spring.security.oauth2.resourceserver.jwt.issuer-uri=",
      "spring.security.oauth2.resourceserver.jwt.audiences=authzen-credential-pdp",
      "forwardmeasure.authzen.credential-pdp.bundles=entity-intelligence=entity-intelligence,"
          + "indexical=indexical,selfsame=selfsame,nexograph=nexograph,"
          + "agent-ensemble=agent-ensemble,decision-engine=decision-engine,platform=platform"
    })
class CredentialPdpSpringTest {
  @Value("${local.server.port}")
  int port;

  private final HttpClient http = HttpClient.newHttpClient();

  @Test
  void isReadyWithItsPoliciesLoaded() throws Exception {
    var response =
        http.send(
            HttpRequest.newBuilder(
                    URI.create("http://localhost:" + port + "/actuator/health/readiness"))
                .build(),
            HttpResponse.BodyHandlers.ofString());

    assertEquals(200, response.statusCode());
  }

  @Test
  void refusesAnUnauthenticatedQuestion() throws Exception {
    var response =
        http.send(
            HttpRequest.newBuilder(
                    URI.create("http://localhost:" + port + "/access/v1/evaluations"))
                .header("Content-Type", "application/json")
                .header("X-Request-ID", "8d3f7c1e-1b2a-4c5d-9e8f-0a1b2c3d4e5f")
                .POST(
                    HttpRequest.BodyPublishers.ofString(
                        new ObjectMapper().writeValueAsString(new CredentialUseEvaluations())))
                .build(),
            HttpResponse.BodyHandlers.ofString());

    assertEquals(401, response.statusCode());
  }
}
