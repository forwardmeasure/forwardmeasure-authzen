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
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * The AuthZEN subject of a credential-use question: one step of one published workflow revision.
 *
 * @param workflowNamespace the bundle's workflow namespace (the DID's bundle name)
 * @param workflowName the workflow's full name: the namespace, a hyphen, and its short name
 * @param stepName the step's name (task names on its path joined with /, never an index): what
 *     policies grant by
 * @param taskPath the step's compiled task path, as the plan compiler names it, for audit
 */
public record WorkflowStep(
    String workflowNamespace,
    String workflowName,
    UUID workflowId,
    UUID revisionId,
    String definitionSha256,
    String stepName,
    String taskPath) {
  private static final Pattern SHA256 = Pattern.compile("[0-9a-f]{64}");

  public WorkflowStep {
    if (workflowNamespace == null || !CredentialUsePolicy.NAME.matcher(workflowNamespace).matches())
      throw new IllegalArgumentException("Workflow namespace required, not " + workflowNamespace);
    if (workflowName == null || !workflowName.startsWith(workflowNamespace + "-"))
      throw new IllegalArgumentException(
          "Workflow " + workflowName + " is not named in namespace " + workflowNamespace);
    Objects.requireNonNull(workflowId, "workflowId");
    Objects.requireNonNull(revisionId, "revisionId");
    if (definitionSha256 == null || !SHA256.matcher(definitionSha256).matches())
      throw new IllegalArgumentException("Exact definition digest required");
    if (stepName == null || !CredentialUsePolicy.STEP_NAME.matcher(stepName).matches())
      throw new IllegalArgumentException("Step name required (never an index), not " + stepName);
    if (taskPath == null || !taskPath.startsWith("/") || taskPath.length() < 2)
      throw new IllegalArgumentException("Exact compiled task path required, not " + taskPath);
  }

  /** The workflow's short name: its full name without the namespace. */
  public String shortName() {
    return workflowName.substring(workflowNamespace.length() + 1);
  }

  /** The AuthZEN subject id: the revision and the step, by name. */
  public String subjectId() {
    return revisionId + "#" + stepName;
  }
}
