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

/**
 * An AuthZEN decision on one credential-use question.
 *
 * @param reason why it was denied, naming what differed; empty when permitted
 * @param policyVersion the version of the policies it was made under
 */
public record CredentialUseDecision(
    boolean permitted,
    String reason,
    String policyVersion,
    String ruleset,
    long rulesetVersion,
    String rule) {
  /**
   * @param ruleset the decision-engine ruleset that decided (empty when none was asked)
   * @param rulesetVersion its version that decided (0 when none was asked)
   * @param rule the grant that permitted (empty for a denial)
   */
  public CredentialUseDecision {
    if (ruleset == null || rule == null)
      throw new IllegalArgumentException("A decision names its ruleset and rule, empty for none");
    if (rulesetVersion < 0) throw new IllegalArgumentException("A ruleset version is positive");
    if (reason == null) throw new IllegalArgumentException("reason must not be null");
    if (policyVersion == null || policyVersion.isBlank())
      throw new IllegalArgumentException("A decision names the policy version it was made under");
    if (!permitted && reason.isBlank())
      throw new IllegalArgumentException("A denial must say what differed");
    if (permitted && !reason.isEmpty())
      throw new IllegalArgumentException("A permit carries no reason");
  }

  public CredentialUseDecision(boolean permitted, String reason, String policyVersion) {
    this(permitted, reason, policyVersion, "", 0, "");
  }

  public static CredentialUseDecision permit(String policyVersion) {
    return new CredentialUseDecision(true, "", policyVersion);
  }

  public static CredentialUseDecision deny(String policyVersion, String reason) {
    return new CredentialUseDecision(false, reason, policyVersion);
  }
}
