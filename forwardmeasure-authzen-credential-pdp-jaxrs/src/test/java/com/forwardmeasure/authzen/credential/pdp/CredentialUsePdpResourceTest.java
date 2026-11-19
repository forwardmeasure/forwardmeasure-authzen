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
package com.forwardmeasure.authzen.credential.pdp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.forwardmeasure.authzen.credential.CredentialUse;
import com.forwardmeasure.authzen.credential.CredentialUseQuestion;
import com.forwardmeasure.authzen.credential.DestinationOperation;
import com.forwardmeasure.authzen.credential.OperationKind;
import com.forwardmeasure.authzen.credential.WorkflowStep;
import com.forwardmeasure.authzen.credential.api.model.CredentialUseDecision;
import com.forwardmeasure.authzen.credential.api.model.CredentialUseDecisions;
import com.forwardmeasure.authzen.credential.api.model.Problem;
import com.forwardmeasure.authzen.credential.wire.CredentialUseWire;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/**
 * The PDP resource over the products' real policies, called directly (no server, no framework): who
 * may ask, the decisions, the X-Request-ID echo, and the refusal of a malformed question.
 */
class CredentialUsePdpResourceTest {
  private static final Map<String, String> BUNDLES =
      Map.of(
          "entity-intelligence", "entity-intelligence",
          "indexical", "indexical",
          "selfsame", "selfsame",
          "nexograph", "nexograph",
          "agent-ensemble", "agent-ensemble",
          "decision-engine", "decision-engine",
          "platform", "platform");
  private static final CredentialUseCallers.Caller EVALUATOR =
      CredentialUseCallers.Caller.fromClaims(
          Map.of(
              "azp",
              "openworkflow",
              "realm_access",
              Map.of("roles", List.of(CredentialUsePdpResource.EVALUATOR_ROLE))));
  private static final UUID REQUEST = UUID.fromString("8d3f7c1e-1b2a-4c5d-9e8f-0a1b2c3d4e5f");

  private static CredentialUsePdpResource resource(Optional<CredentialUseCallers.Caller> caller) {
    return new CredentialUsePdpResource(CredentialUsePdp.evaluator(BUNDLES), () -> caller);
  }

  private static CredentialUseQuestion claim(String credential) {
    return new CredentialUseQuestion(
        UUID.fromString("3f1b8a52-6c0e-4c4f-9a43-1d2b9e8f7a10"),
        new WorkflowStep(
            "selfsame",
            "selfsame-entity-resolution",
            UUID.fromString("6b0c6f0e-2a8e-4f4e-8f69-0d2e4b8f1a10"),
            UUID.fromString("0d6f0f3a-6a43-4c5b-9a2b-3f3b8f6c2f11"),
            "a".repeat(64),
            "scoreCandidates/score/claim",
            "/do/2/scoreCandidates/do/0/score/function/0/resolveCandidate/do/2/claim/try/0/request"),
        credential,
        CredentialUse.AUTHENTICATION,
        new DestinationOperation(
            OperationKind.OPENAPI_OPERATION,
            "selfsame",
            "selfsame.openapi.yaml",
            "b".repeat(64),
            "claimResolutionRunCandidate",
            "POST",
            "/runs/{run_id}/candidates/{candidate_id}/claim",
            List.of()));
  }

  @Test
  void decidesABatchInOrderAndEchoesTheRequestId() {
    var response =
        resource(Optional.of(EVALUATOR))
            .evaluateCredentialUses(
                REQUEST,
                CredentialUseWire.evaluations(
                    List.of(claim("selfsame-service"), claim("selfsame-admin"))));

    assertEquals(200, response.getStatus());
    assertEquals(REQUEST.toString(), response.getHeaderString("X-Request-ID"));
    var decisions = ((CredentialUseDecisions) response.getEntity()).getEvaluations();
    assertEquals(2, decisions.size());
    assertTrue(decisions.get(0).getDecision());
    assertEquals("", decisions.get(0).getContext().getReason());
    assertFalse(decisions.get(1).getDecision());
    assertTrue(
        decisions
            .get(1)
            .getContext()
            .getReason()
            .contains(
                "does not let step scoreCandidates/score/claim use credential selfsame-admin"));
    assertTrue(decisions.get(0).getContext().getPolicyVersion().matches("[0-9a-f]{64}"));
  }

  @Test
  void decidesOneQuestion() {
    var response =
        resource(Optional.of(EVALUATOR))
            .evaluateCredentialUse(
                REQUEST, CredentialUseWire.evaluation(claim("selfsame-service")));

    assertEquals(200, response.getStatus());
    assertTrue(((CredentialUseDecision) response.getEntity()).getDecision());
  }

  @Test
  void refusesAnUnauthenticatedCaller() {
    var response =
        resource(Optional.empty())
            .evaluateCredentialUses(
                REQUEST, CredentialUseWire.evaluations(List.of(claim("selfsame-service"))));

    assertEquals(401, response.getStatus());
    assertEquals(REQUEST.toString(), response.getHeaderString("X-Request-ID"));
  }

  @Test
  void refusesACallerWithoutTheEvaluatorRole() {
    var response =
        resource(
                Optional.of(
                    CredentialUseCallers.Caller.fromClaims(
                        Map.of("azp", "someone", "realm_access", Map.of("roles", List.of())))))
            .evaluateCredentialUses(
                REQUEST, CredentialUseWire.evaluations(List.of(claim("selfsame-service"))));

    assertEquals(403, response.getStatus());
    assertEquals(
        "The caller's token does not carry the realm role credential-use-evaluator",
        ((Problem) response.getEntity()).getDetail());
  }

  @Test
  void refusesAQuestionWhoseIdsDisagreeWithItsPropertiesNamingWhy() {
    var evaluation = CredentialUseWire.evaluation(claim("selfsame-service"));
    evaluation.getResource().setId("selfsame/selfsame.openapi.yaml#somethingElse");

    var response = resource(Optional.of(EVALUATOR)).evaluateCredentialUse(REQUEST, evaluation);

    assertEquals(400, response.getStatus());
    assertTrue(
        ((Problem) response.getEntity())
            .getDetail()
            .contains("is not the operation its properties"));
  }

  @Test
  void readsTheConfiguredBundleAliasesAndNamesAMalformedPair() {
    assertEquals(
        Map.of("selfsame", "selfsame", "platform", "platform"),
        CredentialUsePdp.bundles(" selfsame=selfsame , platform=platform"));
    assertEquals(
        CredentialUsePdp.BUNDLES_PROPERTY + " holds platform, not alias=namespace",
        assertThrows(
                IllegalArgumentException.class,
                () -> CredentialUsePdp.bundles("selfsame=selfsame,platform"))
            .getMessage());
    assertThrows(IllegalArgumentException.class, () -> CredentialUsePdp.bundles("a=b,a=c"));
  }

  @Test
  void refusesToStartWithoutBundleAliasesOrWithAnUnmappedOne() {
    assertThrows(IllegalArgumentException.class, () -> CredentialUsePdp.evaluator(Map.of()));
    var refused =
        assertThrows(
            IllegalArgumentException.class,
            () -> CredentialUsePdp.evaluator(Map.of("selfsame", "selfsame")));
    assertTrue(refused.getMessage().contains("does not map to a workflow namespace"));
  }

  @Test
  void servesTheApprovedRulesOfAWorkflowAndThePolicyVersion() {
    var policies =
        new CredentialUsePolicyResource(
            CredentialUsePdp.evaluator(BUNDLES), () -> Optional.of(EVALUATOR));

    var version = policies.getCredentialUsePolicyVersion(REQUEST);
    assertEquals(200, version.getStatus());
    assertEquals(REQUEST.toString(), version.getHeaderString("X-Request-ID"));
    var approved = policies.getApprovedCredentialUsePolicy(REQUEST, "selfsame-entity-resolution");
    assertEquals(200, approved.getStatus());
    var body =
        (com.forwardmeasure.authzen.credential.api.model.ApprovedCredentialUsePolicy)
            approved.getEntity();
    assertTrue(
        body.getRules().stream()
            .anyMatch(
                rule ->
                    rule.getStepName().equals("scoreCandidates/score/claim")
                        && rule.getOperation()
                            .getOperationId()
                            .equals("claimResolutionRunCandidate")));
    assertEquals(
        ((com.forwardmeasure.authzen.credential.api.model.CredentialUsePolicyVersion)
                version.getEntity())
            .getPolicyVersion(),
        body.getPolicyVersion());
    assertEquals(
        404, policies.getApprovedCredentialUsePolicy(REQUEST, "selfsame-other").getStatus());
    assertEquals(
        401,
        new CredentialUsePolicyResource(CredentialUsePdp.evaluator(BUNDLES), Optional::empty)
            .getCredentialUsePolicyVersion(REQUEST)
            .getStatus());
  }
}
