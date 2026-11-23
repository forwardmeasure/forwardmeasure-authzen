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
import java.util.Optional;

/**
 * The approved credential-use rules, as publication compares a workflow's derived calls with them:
 * the PDP's own policy set in process, or the PDP over HTTP. Enforcement points fail closed: a
 * source that cannot answer throws {@link
 * com.forwardmeasure.authzen.AuthorizationUnavailableException}.
 */
public interface CredentialUsePolicies {
  /**
   * The version every decision is currently made under: it changes whenever a ruleset decided by
   * gets a new active version, which drops every cached decision.
   */
  String version();

  /**
   * The approved grants of the workflow with this full name in the tenant; empty when no ruleset
   * governs it.
   */
  Optional<ApprovedPolicy> approved(java.util.UUID tenantId, String workflowName);

  /**
   * One workflow's approved rules, one per step, credential, use and operation.
   *
   * @param regenerate the command that regenerates the workflow's policy file
   */
  record ApprovedPolicy(
      String workflowName, String policyVersion, String regenerate, List<ApprovedRule> rules) {
    public ApprovedPolicy {
      Objects.requireNonNull(workflowName, "workflowName");
      Objects.requireNonNull(policyVersion, "policyVersion");
      Objects.requireNonNull(regenerate, "regenerate");
      rules = List.copyOf(Objects.requireNonNull(rules, "rules"));
    }
  }

  /**
   * One approved grant: this step may use this credential, for this use, on this operation.
   *
   * @param bundle the workflow namespace of the bundle whose document defines the operation
   */
  record ApprovedRule(
      String stepName,
      String credential,
      CredentialUse use,
      String bundle,
      String document,
      String operationId) {
    public ApprovedRule {
      Objects.requireNonNull(stepName, "stepName");
      Objects.requireNonNull(credential, "credential");
      Objects.requireNonNull(use, "use");
      Objects.requireNonNull(bundle, "bundle");
      Objects.requireNonNull(document, "document");
      Objects.requireNonNull(operationId, "operationId");
    }

    /** One line naming the step, credential, use and operation, as refusals name them. */
    public String describe() {
      return "step "
          + stepName
          + " using "
          + credential
          + " for "
          + use
          + " on "
          + bundle
          + "/"
          + document
          + "#"
          + operationId;
    }
  }
}
