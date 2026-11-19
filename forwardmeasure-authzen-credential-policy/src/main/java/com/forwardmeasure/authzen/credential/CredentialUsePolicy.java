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

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * One product workflow's approved credential-use policy: which of its steps may use which
 * credential, for what, against which operation of which bundle's contract. Steps are named by
 * {@code StepName} (the names of the do-list and fork-branch tasks on their path, never an index),
 * operations by their contract (method, path and query come from the pinned contract, never from
 * here). The file is generated from the compiled workflow by its product's generator, named in
 * {@code regenerate}; committing the generated file is the approval. Bundles are named by the
 * aliases a workflow's {@code @BUNDLE_DID:<alias>@} references use; the PDP's deployment maps each
 * alias to its workflow namespace.
 *
 * <pre>
 * api_version: authzen.forwardmeasure.com/v1
 * kind: CredentialUsePolicy
 * bundle: entity-intelligence
 * workflow: resolution-auto-match
 * regenerate: mvn -pl forwardmeasure-entity-intelligence-workflows test ...
 * rules:
 * - steps: [followUp, submit]
 *   credential: selfsame-submitter-token
 *   use: AUTHENTICATION
 *   operation: {bundle: selfsame, document: selfsame.openapi.yaml, operation_id: submitResolutionRun}
 * </pre>
 */
public record CredentialUsePolicy(
    String apiVersion,
    String kind,
    String bundle,
    String workflow,
    String regenerate,
    List<Rule> rules) {
  public static final String API_VERSION = "authzen.forwardmeasure.com/v1";
  public static final String KIND = "CredentialUsePolicy";
  static final Pattern NAME = Pattern.compile("[a-z][a-z0-9]*(?:-[a-z0-9]+)*");

  /** A step name: task names joined with {@code /}; no segment is a bare index. */
  public static final Pattern STEP_NAME =
      Pattern.compile(
          "[A-Za-z0-9_.-]*[A-Za-z_.-][A-Za-z0-9_.-]*(/[A-Za-z0-9_.-]*[A-Za-z_.-][A-Za-z0-9_.-]*)*");

  private static final Pattern CREDENTIAL = Pattern.compile("[a-z0-9]([-a-z0-9]*[a-z0-9])?");
  private static final Pattern DOCUMENT = Pattern.compile("[A-Za-z0-9][A-Za-z0-9_.-]*");
  private static final Pattern OPENAPI_OPERATION_ID = Pattern.compile("[A-Za-z_][A-Za-z0-9_.-]*");
  private static final Pattern GRPC_METHOD =
      Pattern.compile("[A-Za-z_][A-Za-z0-9_]*(\\.[A-Za-z_][A-Za-z0-9_]*)*/[A-Za-z_][A-Za-z0-9_]*");

  @JsonCreator
  public CredentialUsePolicy(
      @JsonProperty(value = "api_version", required = true) String apiVersion,
      @JsonProperty(value = "kind", required = true) String kind,
      @JsonProperty(value = "bundle", required = true) String bundle,
      @JsonProperty(value = "workflow", required = true) String workflow,
      @JsonProperty(value = "regenerate", required = true) String regenerate,
      @JsonProperty(value = "rules", required = true) List<Rule> rules) {
    if (!API_VERSION.equals(apiVersion))
      throw new IllegalArgumentException(
          "Credential-use policy api_version must be " + API_VERSION + ", not " + apiVersion);
    if (!KIND.equals(kind))
      throw new IllegalArgumentException(
          "Credential-use policy kind must be " + KIND + ", not " + kind);
    if (bundle == null || !NAME.matcher(bundle).matches())
      throw new IllegalArgumentException(
          "Credential-use policy bundle must be a bundle alias, not " + bundle);
    if (workflow == null || !NAME.matcher(workflow).matches())
      throw new IllegalArgumentException(
          "Credential-use policy workflow must be a workflow name, not " + workflow);
    if (regenerate == null || regenerate.isBlank())
      throw new IllegalArgumentException(
          "Credential-use policy for " + workflow + " must name the command that regenerates it");
    Objects.requireNonNull(rules, "rules");
    if (rules.isEmpty())
      throw new IllegalArgumentException(
          "Credential-use policy for " + workflow + " has no rules: delete it instead");
    var seen = new HashSet<String>();
    for (Rule rule : rules) {
      Objects.requireNonNull(rule, "rule");
      for (String step : rule.steps()) {
        String key = step + " " + rule.credential() + " " + rule.use() + " " + rule.operation();
        if (!seen.add(key))
          throw new IllegalArgumentException(
              "Credential-use policy for "
                  + workflow
                  + " grants step "
                  + step
                  + " "
                  + rule.credential()
                  + " for "
                  + rule.use()
                  + " on "
                  + rule.operation()
                  + " twice");
      }
    }
    this.apiVersion = apiVersion;
    this.kind = kind;
    this.bundle = bundle;
    this.workflow = workflow;
    this.regenerate = regenerate.strip();
    this.rules = List.copyOf(rules);
  }

  /**
   * One approved grant: these steps may use this credential, for this purpose, on this operation.
   *
   * @param steps the steps, by name, sorted and distinct
   */
  public record Rule(
      List<String> steps, String credential, CredentialUse use, Operation operation) {
    @JsonCreator
    public Rule(
        @JsonProperty(value = "steps", required = true) List<String> steps,
        @JsonProperty(value = "credential", required = true) String credential,
        @JsonProperty(value = "use", required = true) CredentialUse use,
        @JsonProperty(value = "operation", required = true) Operation operation) {
      Objects.requireNonNull(steps, "steps");
      if (steps.isEmpty())
        throw new IllegalArgumentException(
            "Credential-use rule for " + credential + " names no step");
      for (String step : steps)
        if (step == null || !STEP_NAME.matcher(step).matches())
          throw new IllegalArgumentException(
              "Credential-use rule must name steps by name (task names joined with /), not "
                  + step);
      if (!steps.stream().sorted().distinct().toList().equals(steps))
        throw new IllegalArgumentException(
            "Credential-use rule for " + credential + " must list its steps sorted and once each");
      if (credential == null || !CREDENTIAL.matcher(credential).matches())
        throw new IllegalArgumentException(
            "Credential-use rule must name a credential reference, not " + credential);
      Objects.requireNonNull(use, "use");
      Objects.requireNonNull(operation, "operation");
      this.steps = List.copyOf(steps);
      this.credential = credential;
      this.use = use;
      this.operation = operation;
    }
  }

  public record Operation(String bundle, String document, String operationId) {
    @JsonCreator
    public Operation(
        @JsonProperty(value = "bundle", required = true) String bundle,
        @JsonProperty(value = "document", required = true) String document,
        @JsonProperty(value = "operation_id", required = true) String operationId) {
      if (bundle == null || !NAME.matcher(bundle).matches())
        throw new IllegalArgumentException(
            "Credential-use operation must name a bundle alias, not " + bundle);
      if (document == null || !DOCUMENT.matcher(document).matches())
        throw new IllegalArgumentException(
            "Credential-use operation must name a bundle document by file name, not " + document);
      if (operationId == null
          || !(OPENAPI_OPERATION_ID.matcher(operationId).matches()
              || GRPC_METHOD.matcher(operationId).matches()))
        throw new IllegalArgumentException(
            "Credential-use operation must name an operationId or a gRPC method, not "
                + operationId);
      this.bundle = bundle;
      this.document = document;
      this.operationId = operationId;
    }

    @Override
    public String toString() {
      return bundle + "/" + document + "#" + operationId;
    }
  }
}
