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
package com.forwardmeasure.authzen.credential.pdp.quarkus;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;

import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.Test;

/**
 * The Quarkus host of the credential-use PDP (container-free, but it boots Quarkus): it starts only
 * with its policies loaded, and refuses an unauthenticated question. The decisions themselves are
 * the shared resource's, covered by CredentialUsePdpResourceTest.
 */
@QuarkusTest
class CredentialPdpQuarkusTest {
  @Test
  void isReadyWithItsPoliciesLoaded() {
    given().when().get("/q/health/ready").then().statusCode(200).body("status", equalTo("UP"));
  }

  @Test
  void refusesAnUnauthenticatedQuestion() {
    given()
        .contentType("application/json")
        .header("X-Request-ID", "8d3f7c1e-1b2a-4c5d-9e8f-0a1b2c3d4e5f")
        .body(new com.forwardmeasure.authzen.credential.api.model.CredentialUseEvaluations())
        .when()
        .post("/access/v1/evaluations")
        .then()
        .statusCode(401);
  }
}
