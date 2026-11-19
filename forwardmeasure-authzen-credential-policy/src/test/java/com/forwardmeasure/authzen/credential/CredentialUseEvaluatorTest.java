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
import java.util.Optional;
import org.junit.jupiter.api.Test;

class CredentialUseEvaluatorTest {
  /** The step entity-resolution.yaml lets claim: claimResolutionRunCandidate. */
  private static final String CLAIM_STEP = "claim";

  private final CredentialUseEvaluator evaluator =
      new CredentialUseEvaluator(Policies.set("entity-resolution.yaml", "document-reading.yaml"));

  private CredentialUseDecision permit() {
    return CredentialUseDecision.permit(evaluator.policyVersion());
  }

  private CredentialUseDecision deny(String reason) {
    return CredentialUseDecision.deny(evaluator.policyVersion(), reason);
  }

  private static CredentialUseQuestion with(
      CredentialUseQuestion question,
      String credential,
      CredentialUse use,
      DestinationOperation op) {
    return new CredentialUseQuestion(
        question.tenantId(), question.step(), credential, use, op, question.sandbox());
  }

  @Test
  void permitsTheApprovedStepAndDeniesTheSameCallAtAnyOtherStep() {
    var claim = Policies.claim(CLAIM_STEP);
    var claimAtAnotherStep = Policies.claim("inserted/claim");

    assertEquals(
        List.of(
            permit(),
            deny("The policy of " + Policies.WORKFLOW + " has no rule for step inserted/claim")),
        evaluator.decide(List.of(claim, claimAtAnotherStep)));
  }

  @Test
  void aStepOfTheWorkflowWithRulesOnlyForOtherCallsIsDenied() {
    // candidates may list, not claim: least privilege per step.
    var claimFromCandidates = Policies.claim("candidates");

    assertEquals(
        deny(
            "The policy of "
                + Policies.WORKFLOW
                + " does not let step candidates use selfsame-service for AUTHENTICATION on "
                + Policies.NAMESPACE
                + "/selfsame.openapi.yaml#claimResolutionRunCandidate"),
        evaluator.evaluate(claimFromCandidates));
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
        deny("No credential-use policy governs workflow " + Policies.NAMESPACE + "-other"),
        evaluator.evaluate(other));
  }

  @Test
  void deniesAnotherCredential() {
    var claim = Policies.claim(CLAIM_STEP);

    assertEquals(
        deny(
            "The policy of "
                + Policies.WORKFLOW
                + " does not let step claim use credential selfsame-admin"),
        evaluator.evaluate(with(claim, "selfsame-admin", claim.use(), claim.operation())));
  }

  @Test
  void deniesAnotherUse() {
    var claim = Policies.claim(CLAIM_STEP);
    var read =
        with(
            claim,
            claim.credential(),
            CredentialUse.RECORDED_OUTCOME_READ,
            Policies.operation(
                Policies.NAMESPACE, "claimResolutionRunCandidate", "GET", "/runs/{run_id}"));

    assertEquals(
        deny(
            "The policy of "
                + Policies.WORKFLOW
                + " does not let step claim use selfsame-service for RECORDED_OUTCOME_READ"),
        evaluator.evaluate(read));
  }

  @Test
  void deniesAnUnapprovedOperation() {
    var claim = Policies.claim(CLAIM_STEP);
    var renew =
        with(
            claim,
            claim.credential(),
            claim.use(),
            Policies.operation(
                Policies.NAMESPACE,
                "renewResolutionRunCandidate",
                "POST",
                "/runs/{run_id}/candidates/{candidate_id}/renew"));

    assertEquals(
        deny(
            "The policy of "
                + Policies.WORKFLOW
                + " does not let step claim use selfsame-service for AUTHENTICATION on "
                + Policies.NAMESPACE
                + "/selfsame.openapi.yaml#renewResolutionRunCandidate"),
        evaluator.evaluate(renew));
  }

  @Test
  void deniesAnOperationOfAnotherBundle() {
    var claim = Policies.claim(CLAIM_STEP);
    var elsewhere =
        with(
            claim,
            claim.credential(),
            claim.use(),
            Policies.operation(
                "forwardmeasure-agent-ensemble-other",
                "claimResolutionRunCandidate",
                "POST",
                "/runs/{run_id}/candidates/{candidate_id}/claim"));

    assertEquals(
        "The policy of "
            + Policies.WORKFLOW
            + " does not let step claim use selfsame-service for AUTHENTICATION on"
            + " forwardmeasure-agent-ensemble-other/selfsame.openapi.yaml"
            + "#claimResolutionRunCandidate",
        evaluator.evaluate(elsewhere).reason());
  }

  @Test
  void permitsAnOperationOfAnotherBundleItsPolicyNames() {
    var step = Policies.step(Policies.NAMESPACE + "-document-reading", "read");
    var model = model("openai-chat-completions.openapi.yaml", "createChatCompletion", "POST");
    var anthropic = model("anthropic-messages.openapi.yaml", "createMessage", "POST");

    assertEquals(
        permit(),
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
    var review =
        new CredentialUseQuestion(
            Policies.TENANT,
            Policies.step(Policies.WORKFLOW, "review"),
            "selfsame-service",
            CredentialUse.RECORDED_OUTCOME_READ,
            Policies.operation(
                Policies.NAMESPACE,
                "getResolutionReviewContext",
                "GET",
                "/runs/{run_id}/decisions/{decision_id}/review"));
    var postRead =
        with(
            review,
            review.credential(),
            review.use(),
            Policies.operation(
                Policies.NAMESPACE,
                "getResolutionReviewContext",
                "POST",
                "/runs/{run_id}/decisions/{decision_id}/review"));

    assertTrue(evaluator.evaluate(postRead).reason().startsWith("Reading a recorded outcome"));
    assertTrue(evaluator.evaluate(review).permitted());
  }

  @Test
  void aSandboxStepIsDecidedByTheTenantsSandboxPolicyNotTheApprovedRules() {
    var claim = Policies.claim("anything/the/draft/names");
    var write =
        sandbox(
            claim,
            new SandboxPolicy.Scope("selfsame-service", SandboxPolicy.Access.WRITE, List.of()));
    var none = sandbox(claim);

    assertEquals(permit(), evaluator.evaluate(write));
    assertEquals(
        deny(
            "The tenant's sandbox policy has no credential scope for selfsame-service, so a"
                + " sandbox run never uses it"),
        evaluator.evaluate(none));
  }

  @Test
  void aSandboxReadScopeAllowsGetAndTheReadOperationsItNamesOnly() {
    var read =
        new SandboxPolicy.Scope(
            "selfsame-service",
            SandboxPolicy.Access.READ,
            List.of(new SandboxPolicy.ReadOperation("POST", "/selfsame/runs/*/search")));
    var claim = Policies.claim(CLAIM_STEP);
    var list =
        with(
            claim,
            claim.credential(),
            claim.use(),
            Policies.operation(
                Policies.NAMESPACE, "listResolutionRunCandidates", "GET", "/runs/{run_id}"));
    var search =
        with(
            claim,
            claim.credential(),
            claim.use(),
            Policies.operation(Policies.NAMESPACE, "searchRun", "POST", "/runs/{run_id}/search"));

    assertEquals(permit(), evaluator.evaluate(sandbox(list, read)));
    assertEquals(permit(), evaluator.evaluate(sandbox(search, read)));
    assertEquals(
        deny(
            "The tenant's sandbox scope for selfsame-service only reads, and POST"
                + " /runs/{run_id}/candidates/{candidate_id}/claim ("
                + Policies.NAMESPACE
                + "/selfsame.openapi.yaml#claimResolutionRunCandidate) is not one of its read"
                + " operations"),
        evaluator.evaluate(sandbox(claim, read)));
  }

  /**
   * A step may hold several grants, each naming one credential, use and operation, and may use
   * nothing else: its second operation is permitted, and an operation it does not list is refused
   * even though another step of the same workflow holds it.
   */
  @Test
  void aStepUsesEachOfItsGrantsAndNothingAnotherStepHolds() {
    var multi =
        new CredentialUseEvaluator(Policies.set("multi-grant-step.yaml", "document-reading.yaml"));
    var extract = Policies.step(Policies.NAMESPACE + "-multi-grant", "extract");
    java.util.function.Function<DestinationOperation, CredentialUseDecision> ask =
        operation ->
            multi.evaluate(
                new CredentialUseQuestion(
                    Policies.TENANT,
                    extract,
                    "reading-llm-api-key",
                    CredentialUse.AUTHENTICATION,
                    operation));

    assertTrue(
        ask.apply(model("openai-chat-completions.openapi.yaml", "createChatCompletion", "POST"))
            .permitted());
    assertTrue(
        ask.apply(model("anthropic-messages.openapi.yaml", "createMessage", "POST")).permitted());
    assertEquals(
        CredentialUseDecision.deny(
            multi.policyVersion(),
            "The policy of "
                + Policies.NAMESPACE
                + "-multi-grant does not let step extract use reading-llm-api-key for"
                + " AUTHENTICATION on "
                + Policies.PLATFORM
                + "/openai-responses.openapi.yaml#createResponse"),
        ask.apply(model("openai-responses.openapi.yaml", "createResponse", "POST")));
  }

  private static CredentialUseQuestion sandbox(
      CredentialUseQuestion question, SandboxPolicy.Scope... scopes) {
    return new CredentialUseQuestion(
        question.tenantId(),
        question.step(),
        question.credential(),
        question.use(),
        question.operation(),
        Optional.of(new SandboxPolicy(List.of(scopes))));
  }

  private static DestinationOperation model(String document, String operationId, String method) {
    return new DestinationOperation(
        OperationKind.OPENAPI_OPERATION,
        Policies.PLATFORM,
        document,
        Policies.CONTRACT_SHA,
        operationId,
        method,
        "/chat/completions",
        List.of());
  }
}
