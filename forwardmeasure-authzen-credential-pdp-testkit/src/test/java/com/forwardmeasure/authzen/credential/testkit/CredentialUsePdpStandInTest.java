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
package com.forwardmeasure.authzen.credential.testkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.forwardmeasure.authzen.credential.CredentialUse;
import com.forwardmeasure.authzen.credential.CredentialUsePolicySet;
import com.forwardmeasure.authzen.credential.CredentialUseQuestion;
import com.forwardmeasure.authzen.credential.DestinationOperation;
import com.forwardmeasure.authzen.credential.OperationKind;
import com.forwardmeasure.authzen.credential.WorkflowStep;
import com.forwardmeasure.authzen.credential.client.ApiClient;
import com.forwardmeasure.authzen.credential.client.AuthzenCredentialUseDecisions;
import com.forwardmeasure.authzen.credential.client.api.AccessEvaluationApi;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** The stand-in answers the real client with the real evaluator's decisions, and records them. */
class CredentialUsePdpStandInTest {
  private static final String POLICY =
      """
      api_version: authzen.forwardmeasure.com/v1
      kind: CredentialUsePolicy
      bundle: records
      workflow: protected
      regenerate: 'written by hand: a test fixture'
      rules:
      - steps: [request]
        credential: service
        use: AUTHENTICATION
        operation: {bundle: records, document: service.openapi.yaml, operation_id: createRecord}
      """;

  private static final String REVOKED =
      """
      api_version: authzen.forwardmeasure.com/v1
      kind: CredentialUsePolicy
      bundle: records
      workflow: protected
      regenerate: 'written by hand: a test fixture'
      rules:
      - steps: [other]
        credential: service
        use: AUTHENTICATION
        operation: {bundle: records, document: service.openapi.yaml, operation_id: createRecord}
      """;

  @Test
  void answersTheClientWithTheEvaluatorsDecisions() {
    try (var pdp =
        new CredentialUsePdpStandIn(
            List.of(new CredentialUsePolicySet.Document("protected.yaml", POLICY)),
            Map.of("records", "records"))) {
      var client = new ApiClient();
      client.setBasePath(pdp.url().toString());
      client.setBearerToken("any");
      var decisions = new AuthzenCredentialUseDecisions(new AccessEvaluationApi(client));

      var answered = decisions.decide(List.of(question("createRecord"), question("deleteRecord")));

      assertTrue(answered.get(0).permitted());
      assertFalse(answered.get(1).permitted());
      assertEquals(2, pdp.asked().size());
    }
  }

  @Test
  void servesTheApprovedRulesAndAVersionThatChangesWithThem() {
    try (var pdp =
        new CredentialUsePdpStandIn(
            List.of(new CredentialUsePolicySet.Document("protected.yaml", POLICY)),
            Map.of("records", "records"))) {
      var client = new ApiClient();
      client.setBasePath(pdp.url().toString());
      client.setBearerToken("any");
      var policies =
          new com.forwardmeasure.authzen.credential.client.AuthzenCredentialUsePolicies(
              new com.forwardmeasure.authzen.credential.client.api.CredentialUsePolicyApi(client));

      var approved = policies.approved("records-protected").orElseThrow();
      assertEquals("written by hand: a test fixture", approved.regenerate());
      assertEquals(
          List.of(
              new com.forwardmeasure.authzen.credential.CredentialUsePolicies.ApprovedRule(
                  "request",
                  "service",
                  CredentialUse.AUTHENTICATION,
                  "records",
                  "service.openapi.yaml",
                  "createRecord")),
          approved.rules());
      assertTrue(policies.approved("records-other").isEmpty());
      String before = policies.version();
      assertEquals(pdp.policyVersion(), before);

      pdp.replacePolicies(List.of(new CredentialUsePolicySet.Document("protected.yaml", REVOKED)));

      assertFalse(before.equals(policies.version()));
    }
  }

  private static CredentialUseQuestion question(String operationId) {
    return new CredentialUseQuestion(
        UUID.randomUUID(),
        new WorkflowStep(
            "records",
            "records-protected",
            UUID.randomUUID(),
            UUID.randomUUID(),
            "a".repeat(64),
            "request",
            "/do/0/request"),
        "service",
        CredentialUse.AUTHENTICATION,
        new DestinationOperation(
            OperationKind.OPENAPI_OPERATION,
            "records",
            "service.openapi.yaml",
            "b".repeat(64),
            operationId,
            "POST",
            "/records",
            List.of()));
  }
}
