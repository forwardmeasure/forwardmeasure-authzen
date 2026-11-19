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
package com.forwardmeasure.authzen.credential;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;

class CredentialUseEvaluatorTest {
  private static final String CLAIM_STEP =
      "/do/2/scoreCandidates/do/0/score/function/0/resolveCandidate/do/2/claim/try/0/claimCandidate"
          + "/function/0/claimResolutionRunCandidate/try/0/request";

  private final CredentialUseEvaluator evaluator =
      new CredentialUseEvaluator(Policies.set("entity-resolution.yaml", "document-reading.yaml"));

  @Test
  void permitsTheDeclaredCredentialUseAndOperationAtAnyStepOfTheWorkflow() {
    var claim = Policies.claim(CLAIM_STEP);
    var claimAtAnotherStep =
        Policies.claim("/do/9/inserted/do/0/claim/function/0/claimResolutionRunCandidate/try/0/r");

    assertEquals(
        List.of(CredentialUseDecision.permit(), CredentialUseDecision.permit()),
        evaluator.decide(List.of(claim, claimAtAnotherStep)));
  }

  @Test
  void deniesAWorkflowWithoutAPolicy() {
    var other =
        new CredentialUseQuestion(
            Policies.TENANT,
            Policies.step(Policies.NAMESPACE + "-other", CLAIM_STEP),
            "selfsame-service",
            CredentialUse.AUTHENTICATION,
            Policies.claim(CLAIM_STEP).operation());

    assertEquals(
        CredentialUseDecision.deny(
            "No credential-use policy governs workflow " + Policies.NAMESPACE + "-other"),
        evaluator.evaluate(other));
  }

  @Test
  void deniesAnotherCredential() {
    var claim = Policies.claim(CLAIM_STEP);
    var other =
        new CredentialUseQuestion(
            claim.tenantId(), claim.step(), "selfsame-admin", claim.use(), claim.operation());

    assertEquals(
        CredentialUseDecision.deny(
            "The policy of " + Policies.WORKFLOW + " has no rule for credential selfsame-admin"),
        evaluator.evaluate(other));
  }

  @Test
  void deniesAnotherUse() {
    var claim = Policies.claim(CLAIM_STEP);
    var read =
        new CredentialUseQuestion(
            claim.tenantId(),
            claim.step(),
            claim.credential(),
            CredentialUse.RECORDED_OUTCOME_READ,
            Policies.operation(
                Policies.NAMESPACE, "listResolutionRunCandidates", "GET", "/runs/{run_id}"));

    assertEquals(
        CredentialUseDecision.deny(
            "The policy of "
                + Policies.WORKFLOW
                + " does not let selfsame-service be used for RECORDED_OUTCOME_READ on "
                + Policies.NAMESPACE
                + "/selfsame.openapi.yaml#listResolutionRunCandidates"),
        evaluator.evaluate(read));
  }

  @Test
  void deniesAnUndeclaredOperation() {
    var claim = Policies.claim(CLAIM_STEP);
    var renew =
        new CredentialUseQuestion(
            claim.tenantId(),
            claim.step(),
            claim.credential(),
            claim.use(),
            Policies.operation(
                Policies.NAMESPACE,
                "renewResolutionRunCandidate",
                "POST",
                "/runs/{run_id}/candidates/{candidate_id}/renew"));

    assertEquals(
        CredentialUseDecision.deny(
            "The policy of "
                + Policies.WORKFLOW
                + " does not let selfsame-service be used for AUTHENTICATION on "
                + Policies.NAMESPACE
                + "/selfsame.openapi.yaml#renewResolutionRunCandidate"),
        evaluator.evaluate(renew));
  }

  @Test
  void deniesAnOperationOfAnotherBundle() {
    var claim = Policies.claim(CLAIM_STEP);
    var elsewhere =
        new CredentialUseQuestion(
            claim.tenantId(),
            claim.step(),
            claim.credential(),
            claim.use(),
            Policies.operation(
                "forwardmeasure-agent-ensemble-other",
                "claimResolutionRunCandidate",
                "POST",
                "/runs/{run_id}/candidates/{candidate_id}/claim"));

    var decision = evaluator.evaluate(elsewhere);

    assertEquals(
        "The policy of "
            + Policies.WORKFLOW
            + " does not let selfsame-service be used for AUTHENTICATION on"
            + " forwardmeasure-agent-ensemble-other/selfsame.openapi.yaml"
            + "#claimResolutionRunCandidate",
        decision.reason());
  }

  @Test
  void permitsAnOperationOfAnotherBundleItsPolicyNames() {
    var step =
        Policies.step(
            Policies.NAMESPACE + "-document-reading",
            "/do/2/extract/try/0/askModel/try/0/callOpenAiCompatible");
    var model =
        new DestinationOperation(
            OperationKind.OPENAPI_OPERATION,
            Policies.PLATFORM,
            "openai-chat-completions.openapi.yaml",
            Policies.CONTRACT_SHA,
            "createChatCompletion",
            "POST",
            "/chat/completions",
            List.of());
    var anthropic =
        new DestinationOperation(
            OperationKind.OPENAPI_OPERATION,
            Policies.PLATFORM,
            "anthropic-messages.openapi.yaml",
            Policies.CONTRACT_SHA,
            "createMessage",
            "POST",
            "/messages",
            List.of());

    assertEquals(
        CredentialUseDecision.permit(),
        evaluator.evaluate(
            new CredentialUseQuestion(
                Policies.TENANT,
                step,
                "reading-llm-api-key",
                CredentialUse.AUTHENTICATION,
                model)));
    assertEquals(
        false,
        evaluator
            .evaluate(
                new CredentialUseQuestion(
                    Policies.TENANT,
                    step,
                    "reading-llm-api-key",
                    CredentialUse.AUTHENTICATION,
                    anthropic))
            .permitted());
  }

  @Test
  void deniesReadingARecordedOutcomeWithAnythingButGet() {
    var claim = Policies.claim(CLAIM_STEP);
    var postRead =
        new CredentialUseQuestion(
            claim.tenantId(),
            claim.step(),
            claim.credential(),
            CredentialUse.RECORDED_OUTCOME_READ,
            Policies.operation(
                Policies.NAMESPACE,
                "getResolutionReviewContext",
                "POST",
                "/runs/{run_id}/decisions/{decision_id}/review"));
    var getRead =
        new CredentialUseQuestion(
            claim.tenantId(),
            claim.step(),
            claim.credential(),
            CredentialUse.RECORDED_OUTCOME_READ,
            Policies.operation(
                Policies.NAMESPACE,
                "getResolutionReviewContext",
                "GET",
                "/runs/{run_id}/decisions/{decision_id}/review"));

    assertTrue(evaluator.evaluate(postRead).reason().startsWith("Reading a recorded outcome"));
    assertTrue(evaluator.evaluate(getRead).permitted());
  }
}
