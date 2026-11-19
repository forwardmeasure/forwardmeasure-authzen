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
package com.forwardmeasure.authzen.credential.wire;

import com.forwardmeasure.authzen.credential.CredentialUseQuestion;
import com.forwardmeasure.authzen.credential.SandboxPolicy;
import com.forwardmeasure.authzen.credential.api.model.CredentialUseContext.GovernedByEnum;
import com.forwardmeasure.authzen.credential.api.model.CredentialUseEvaluation;
import com.forwardmeasure.authzen.credential.api.model.CredentialUseEvaluations;
import com.forwardmeasure.authzen.credential.api.model.EvaluationsOptions;
import com.forwardmeasure.authzen.credential.api.model.SandboxCredentialScope;
import com.forwardmeasure.authzen.credential.api.model.SandboxReadOperation;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/** The credential-use AuthZEN requests a client sends and a PDP accepts. */
public final class CredentialUseWire {
  private static final CredentialUseWireMapper MAPPER = CredentialUseWireMapper.INSTANCE;

  private CredentialUseWire() {}

  /** One complete evaluation per question, decided with execute_all semantics. */
  public static CredentialUseEvaluations evaluations(List<CredentialUseQuestion> questions) {
    List<CredentialUseQuestion> asked = List.copyOf(questions);
    if (asked.isEmpty())
      throw new IllegalArgumentException("A credential-use batch needs at least one question");
    return new CredentialUseEvaluations()
        .evaluations(asked.stream().map(CredentialUseWire::evaluation).toList())
        .options(
            new EvaluationsOptions()
                .evaluationsSemantic(EvaluationsOptions.EvaluationsSemanticEnum.EXECUTE_ALL));
  }

  /** One question's evaluation, with who governs it and, for a sandbox step, the sandbox scopes. */
  public static CredentialUseEvaluation evaluation(CredentialUseQuestion question) {
    CredentialUseEvaluation evaluation = MAPPER.toEvaluation(question);
    if (question.sandbox().isEmpty()) {
      evaluation.getContext().governedBy(GovernedByEnum.CREDENTIAL_USE_POLICY);
    } else {
      evaluation.getContext().governedBy(GovernedByEnum.SANDBOX_POLICY);
      for (SandboxPolicy.Scope scope : question.sandbox().get().credentialScopes()) {
        var wire =
            new SandboxCredentialScope()
                .credential(scope.credential())
                .access(
                    scope.access() == SandboxPolicy.Access.READ
                        ? SandboxCredentialScope.AccessEnum.READ
                        : SandboxCredentialScope.AccessEnum.WRITE);
        for (SandboxPolicy.ReadOperation read : scope.readOperations())
          wire.addReadOperationsItem(
              new SandboxReadOperation().method(read.method()).path(read.path()));
        evaluation.getContext().addSandboxCredentialScopesItem(wire);
      }
    }
    return evaluation;
  }

  /**
   * The question a received evaluation asks.
   *
   * @throws IllegalArgumentException naming what is wrong when the evaluation's subject or resource
   *     id disagrees with its properties, or a property is invalid
   */
  public static CredentialUseQuestion question(CredentialUseEvaluation evaluation) {
    Objects.requireNonNull(evaluation, "evaluation");
    CredentialUseQuestion mapped = MAPPER.toQuestion(evaluation);
    var context = Objects.requireNonNull(evaluation.getContext(), "context");
    Optional<SandboxPolicy> sandbox;
    if (context.getGovernedBy() == GovernedByEnum.SANDBOX_POLICY) {
      List<SandboxPolicy.Scope> scopes = new ArrayList<>();
      for (SandboxCredentialScope wire : nullSafe(context.getSandboxCredentialScopes())) {
        List<SandboxPolicy.ReadOperation> reads = new ArrayList<>();
        for (SandboxReadOperation read : nullSafe(wire.getReadOperations()))
          reads.add(new SandboxPolicy.ReadOperation(read.getMethod(), read.getPath()));
        scopes.add(
            new SandboxPolicy.Scope(
                wire.getCredential(),
                Objects.requireNonNull(wire.getAccess(), "access")
                        == SandboxCredentialScope.AccessEnum.READ
                    ? SandboxPolicy.Access.READ
                    : SandboxPolicy.Access.WRITE,
                reads));
      }
      sandbox = Optional.of(new SandboxPolicy(scopes));
    } else if (context.getGovernedBy() == GovernedByEnum.CREDENTIAL_USE_POLICY) {
      if (!nullSafe(context.getSandboxCredentialScopes()).isEmpty())
        throw new IllegalArgumentException(
            "A question governed by the credential-use policy carries no sandbox scopes");
      sandbox = Optional.empty();
    } else {
      throw new IllegalArgumentException("A question names what governs it (governed_by)");
    }
    CredentialUseQuestion question =
        new CredentialUseQuestion(
            mapped.tenantId(),
            mapped.step(),
            mapped.credential(),
            mapped.use(),
            mapped.operation(),
            sandbox);
    if (!question.step().subjectId().equals(evaluation.getSubject().getId()))
      throw new IllegalArgumentException(
          "Subject id "
              + evaluation.getSubject().getId()
              + " is not the step its properties name, "
              + question.step().subjectId());
    if (!question.operation().resourceId().equals(evaluation.getResource().getId()))
      throw new IllegalArgumentException(
          "Resource id "
              + evaluation.getResource().getId()
              + " is not the operation its properties name, "
              + question.operation().resourceId());
    return question;
  }

  private static <T> List<T> nullSafe(List<T> values) {
    return values == null ? List.of() : values;
  }
}
