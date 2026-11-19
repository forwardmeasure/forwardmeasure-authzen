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

import java.util.List;
import java.util.Objects;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The credential-use decision itself, over one {@link CredentialUsePolicySet}: a step may use a
 * credential for a purpose on an operation exactly when its workflow's policy has a rule naming
 * that credential, that purpose and that operation of that bundle's contract. Everything else is
 * denied with a reason naming what differed. The PDP serves this; the publisher's tests and the
 * "grants against real requests" test run it in process over the products' real policies.
 */
public final class CredentialUseEvaluator implements CredentialUseDecisions {
  private static final Logger LOG = LoggerFactory.getLogger(CredentialUseEvaluator.class);

  private final CredentialUsePolicySet policies;

  public CredentialUseEvaluator(CredentialUsePolicySet policies) {
    this.policies = Objects.requireNonNull(policies, "policies");
  }

  /** The version of the policies every decision of this evaluator was made under. */
  public String policyVersion() {
    return policies.version();
  }

  @Override
  public List<CredentialUseDecision> decide(List<CredentialUseQuestion> questions) {
    return List.copyOf(questions).stream().map(this::evaluate).toList();
  }

  /** Decides one question, logging a denial with its reason. */
  public CredentialUseDecision evaluate(CredentialUseQuestion question) {
    Objects.requireNonNull(question, "question");
    CredentialUseDecision decision = decision(question);
    if (!decision.permitted())
      LOG.warn(
          "Credential use denied under policy version {}: {}: {}",
          policies.version(),
          question.describe(),
          decision.reason());
    return decision;
  }

  private CredentialUseDecision decision(CredentialUseQuestion question) {
    WorkflowStep step = question.step();
    DestinationOperation operation = question.operation();
    if (question.use() == CredentialUse.RECORDED_OUTCOME_READ && !operation.method().equals("GET"))
      return CredentialUseDecision.deny(
          "Reading a recorded outcome needs a GET operation, and "
              + operation.resourceId()
              + " is "
              + operation.method());
    var policy = policies.forWorkflow(step.workflowName());
    if (policy.isEmpty())
      return CredentialUseDecision.deny(
          "No credential-use policy governs workflow " + step.workflowName());
    var forCredential =
        policy.get().rules().stream()
            .filter(rule -> rule.credential().equals(question.credential()))
            .toList();
    if (forCredential.isEmpty())
      return CredentialUseDecision.deny(
          "The policy of "
              + step.workflowName()
              + " has no rule for credential "
              + question.credential());
    var forUse = forCredential.stream().filter(rule -> rule.use() == question.use()).toList();
    if (forUse.isEmpty())
      return CredentialUseDecision.deny(
          "The policy of "
              + step.workflowName()
              + " does not let "
              + question.credential()
              + " be used for "
              + question.use());
    if (forUse.stream()
        .flatMap(rule -> rule.operations().stream())
        .noneMatch(declared -> names(declared, operation)))
      return CredentialUseDecision.deny(
          "The policy of "
              + step.workflowName()
              + " does not let "
              + question.credential()
              + " be used for "
              + question.use()
              + " on "
              + operation.resourceId());
    return CredentialUseDecision.permit();
  }

  /** Whether a policy's operation, its bundle alias resolved, is the one the step calls. */
  private boolean names(CredentialUsePolicy.Operation declared, DestinationOperation operation) {
    return declared.document().equals(operation.document())
        && declared.operationId().equals(operation.operationId())
        && policies.namespace(declared.bundle()).map(operation.bundle()::equals).orElse(false);
  }
}
