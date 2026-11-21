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

import com.forwardmeasure.authzen.AuthorizationUnavailableException;
import java.util.List;

/**
 * A source of credential-use decisions: the decision engine, each workflow's credentials/ ruleset
 * (forwardmeasure-platform docs/credential-checks-on-fde-design-2026-11-21.md). Enforcement points
 * fail closed: a source that cannot answer throws {@link AuthorizationUnavailableException}, never
 * a permit.
 */
public interface CredentialUseDecisions {
  /**
   * Decides every question (AuthZEN {@code execute_all} semantics), returning one decision per
   * question in the same order.
   *
   * @throws AuthorizationUnavailableException when no usable decision could be had for every
   *     question
   */
  List<CredentialUseDecision> decide(List<CredentialUseQuestion> questions);

  /** Decides one question. */
  default CredentialUseDecision decide(CredentialUseQuestion question) {
    List<CredentialUseDecision> decisions = decide(List.of(question));
    if (decisions.size() != 1)
      throw new AuthorizationUnavailableException(
          "Credential-use decision source answered "
              + decisions.size()
              + " decisions for one question");
    return decisions.getFirst();
  }
}
