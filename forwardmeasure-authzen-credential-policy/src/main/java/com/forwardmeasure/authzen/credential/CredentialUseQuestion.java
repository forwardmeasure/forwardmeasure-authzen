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

import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * One AuthZEN credential-use question: may this workflow step use this credential, for this
 * purpose, against this operation? Subject = {@link WorkflowStep}, action = {@code credential:use}
 * with the credential and use as properties, resource = {@link DestinationOperation}.
 *
 * @param tenantId the tenant the revision is published in; context for audit and cache separation
 * @param sandbox for a sandbox revision or run, the tenant's sandbox policy it is decided by; empty
 *     for a production one, which the approved per-step rules decide
 */
public record CredentialUseQuestion(
    UUID tenantId,
    WorkflowStep step,
    String credential,
    CredentialUse use,
    DestinationOperation operation,
    Optional<SandboxPolicy> sandbox) {
  /** The AuthZEN action name of every credential-use question. */
  public static final String ACTION = "credential:use";

  public CredentialUseQuestion {
    Objects.requireNonNull(tenantId, "tenantId");
    Objects.requireNonNull(step, "step");
    if (credential == null || credential.isBlank())
      throw new IllegalArgumentException("Credential reference required");
    Objects.requireNonNull(use, "use");
    Objects.requireNonNull(operation, "operation");
    Objects.requireNonNull(sandbox, "sandbox");
  }

  /** A production revision's question, decided by its workflow's approved rules. */
  public CredentialUseQuestion(
      UUID tenantId,
      WorkflowStep step,
      String credential,
      CredentialUse use,
      DestinationOperation operation) {
    this(tenantId, step, credential, use, operation, Optional.empty());
  }

  /** One line naming the step, credential, use and operation, for refusals and logs. */
  public String describe() {
    return (sandbox.isPresent() ? "sandbox step " : "step ")
        + step.stepName()
        + " of "
        + step.workflowName()
        + " using "
        + credential
        + " for "
        + use
        + " on "
        + operation.resourceId();
  }
}
