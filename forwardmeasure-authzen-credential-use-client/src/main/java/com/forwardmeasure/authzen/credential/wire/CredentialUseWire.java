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
import com.forwardmeasure.authzen.credential.api.model.CredentialUseEvaluation;
import com.forwardmeasure.authzen.credential.api.model.CredentialUseEvaluations;
import com.forwardmeasure.authzen.credential.api.model.EvaluationsOptions;
import java.util.List;
import java.util.Objects;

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
        .evaluations(asked.stream().map(MAPPER::toEvaluation).toList())
        .options(
            new EvaluationsOptions()
                .evaluationsSemantic(EvaluationsOptions.EvaluationsSemanticEnum.EXECUTE_ALL));
  }

  /**
   * The question a received evaluation asks.
   *
   * @throws IllegalArgumentException naming what is wrong when the evaluation's subject or resource
   *     id disagrees with its properties, or a property is invalid
   */
  public static CredentialUseQuestion question(CredentialUseEvaluation evaluation) {
    Objects.requireNonNull(evaluation, "evaluation");
    CredentialUseQuestion question = MAPPER.toQuestion(evaluation);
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
}
