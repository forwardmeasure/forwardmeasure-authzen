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
 * The credential-use decision itself, over one {@link CredentialUsePolicySet}. A production step
 * may use a credential for a purpose on an operation exactly when its workflow's approved policy
 * has a rule naming that step (by name), that credential, that purpose and that operation of that
 * bundle's contract. A sandbox step (a sandbox revision, or any step of a sandbox run) is decided
 * by the tenant's sandbox policy the question carries instead: its credential needs a scope, and a
 * read scope allows GET and HEAD and only the POST operations it names. Everything else is denied
 * with a reason naming what differed. The PDP serves this; publication's tests and the "grants
 * against real requests" tests run it in process over the products' real policies.
 */
public final class CredentialUseEvaluator implements CredentialUseDecisions {
  private static final Logger LOG = LoggerFactory.getLogger(CredentialUseEvaluator.class);

  private final CredentialUsePolicySet policies;

  public CredentialUseEvaluator(CredentialUsePolicySet policies) {
    this.policies = Objects.requireNonNull(policies, "policies");
  }

  /** The version of the policies every decision of this evaluator is made under. */
  public String policyVersion() {
    return policies.version();
  }

  /** The approved policies this evaluator decides by. */
  public CredentialUsePolicySet policies() {
    return policies;
  }

  @Override
  public List<CredentialUseDecision> decide(List<CredentialUseQuestion> questions) {
    return List.copyOf(questions).stream().map(this::evaluate).toList();
  }

  /** Decides one question, logging a denial with its reason. */
  public CredentialUseDecision evaluate(CredentialUseQuestion question) {
    Objects.requireNonNull(question, "question");
    String refusal =
        question
            .sandbox()
            .map(sandbox -> sandboxRefusal(question, sandbox))
            .orElseGet(() -> refusal(question));
    if (refusal.isEmpty()) return CredentialUseDecision.permit(policies.version());
    LOG.warn(
        "Credential use denied under policy version {}: {}: {}",
        policies.version(),
        question.describe(),
        refusal);
    return CredentialUseDecision.deny(policies.version(), refusal);
  }

  /** What differed from the approved rules; empty when a rule permits the question. */
  private String refusal(CredentialUseQuestion question) {
    WorkflowStep step = question.step();
    DestinationOperation operation = question.operation();
    if (question.use() == CredentialUse.RECORDED_OUTCOME_READ && !operation.method().equals("GET"))
      return "Reading a recorded outcome needs a GET operation, and "
          + operation.resourceId()
          + " is "
          + operation.method();
    var policy = policies.forWorkflow(step.workflowName());
    if (policy.isEmpty()) return "No credential-use policy governs workflow " + step.workflowName();
    var forStep =
        policy.get().rules().stream()
            .filter(rule -> rule.steps().contains(step.stepName()))
            .toList();
    if (forStep.isEmpty())
      return "The policy of " + step.workflowName() + " has no rule for step " + step.stepName();
    var forCredential =
        forStep.stream().filter(rule -> rule.credential().equals(question.credential())).toList();
    if (forCredential.isEmpty())
      return "The policy of "
          + step.workflowName()
          + " does not let step "
          + step.stepName()
          + " use credential "
          + question.credential();
    var forUse = forCredential.stream().filter(rule -> rule.use() == question.use()).toList();
    if (forUse.isEmpty())
      return "The policy of "
          + step.workflowName()
          + " does not let step "
          + step.stepName()
          + " use "
          + question.credential()
          + " for "
          + question.use();
    if (forUse.stream().noneMatch(rule -> names(rule.operation(), operation)))
      return "The policy of "
          + step.workflowName()
          + " does not let step "
          + step.stepName()
          + " use "
          + question.credential()
          + " for "
          + question.use()
          + " on "
          + operation.resourceId();
    return "";
  }

  /** What the tenant's sandbox policy does not allow; empty when it allows the question. */
  private static String sandboxRefusal(CredentialUseQuestion question, SandboxPolicy sandbox) {
    DestinationOperation operation = question.operation();
    var scope =
        sandbox.credentialScopes().stream()
            .filter(candidate -> candidate.credential().equals(question.credential()))
            .findFirst();
    if (scope.isEmpty())
      return "The tenant's sandbox policy has no credential scope for "
          + question.credential()
          + ", so a sandbox run never uses it";
    if (scope.get().access() == SandboxPolicy.Access.WRITE) return "";
    String method = operation.method();
    if (question.use() == CredentialUse.RECORDED_OUTCOME_READ && !method.equals("GET"))
      return "Reading a recorded outcome needs a GET operation, and "
          + operation.resourceId()
          + " is "
          + method;
    if (method.equals("GET") || method.equals("HEAD")) return "";
    if (method.equals("POST")
        && scope.get().readOperations().stream()
            .anyMatch(read -> read.names(method, operation.pathTemplate()))) return "";
    return "The tenant's sandbox scope for "
        + question.credential()
        + " only reads, and "
        + method
        + " "
        + operation.pathTemplate()
        + " ("
        + operation.resourceId()
        + ") is not one of its read operations";
  }

  /** Whether a policy's operation, its bundle alias resolved, is the one the step calls. */
  private boolean names(CredentialUsePolicy.Operation declared, DestinationOperation operation) {
    return declared.document().equals(operation.document())
        && declared.operationId().equals(operation.operationId())
        && policies.namespace(declared.bundle()).map(operation.bundle()::equals).orElse(false);
  }
}
