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
 * One product workflow's credential-use policy: which credentials the workflow may use, for what,
 * and against which operations of its own bundle's contracts. It names no task path (the step is
 * the AuthZEN subject, and the publisher finds the steps that call each operation) and no raw HTTP
 * (method, path and query come from the pinned contract).
 *
 * <pre>
 * api_version: authzen.forwardmeasure.com/v1
 * kind: CredentialUsePolicy
 * workflow: entity-resolution
 * rules:
 * - credential: selfsame-service
 *   use: AUTHENTICATION
 *   operations:
 *   - document: selfsame.openapi.yaml
 *     operation_id: listResolutionRunCandidates
 * </pre>
 *
 * @param workflow the workflow's short name; its full name is the bundle's workflow namespace, a
 *     hyphen, and this name
 */
public record CredentialUsePolicy(
    String apiVersion, String kind, String workflow, List<Rule> rules) {
  public static final String API_VERSION = "authzen.forwardmeasure.com/v1";
  public static final String KIND = "CredentialUsePolicy";

  static final Pattern NAME = Pattern.compile("[a-z][a-z0-9]*(?:-[a-z0-9]+)*");
  private static final Pattern CREDENTIAL = Pattern.compile("[a-z0-9]([-a-z0-9]*[a-z0-9])?");
  private static final Pattern DOCUMENT = Pattern.compile("[A-Za-z0-9][A-Za-z0-9_.-]*");
  private static final Pattern OPENAPI_OPERATION_ID = Pattern.compile("[A-Za-z_][A-Za-z0-9_.-]*");
  private static final Pattern GRPC_METHOD =
      Pattern.compile("[A-Za-z_][A-Za-z0-9_]*(\\.[A-Za-z_][A-Za-z0-9_]*)*/[A-Za-z_][A-Za-z0-9_]*");

  @JsonCreator
  public CredentialUsePolicy(
      @JsonProperty(value = "api_version", required = true) String apiVersion,
      @JsonProperty(value = "kind", required = true) String kind,
      @JsonProperty(value = "workflow", required = true) String workflow,
      @JsonProperty(value = "rules", required = true) List<Rule> rules) {
    if (!API_VERSION.equals(apiVersion))
      throw new IllegalArgumentException(
          "Credential-use policy api_version must be " + API_VERSION + ", not " + apiVersion);
    if (!KIND.equals(kind))
      throw new IllegalArgumentException(
          "Credential-use policy kind must be " + KIND + ", not " + kind);
    if (workflow == null || !NAME.matcher(workflow).matches())
      throw new IllegalArgumentException(
          "Credential-use policy workflow must be a workflow name, not " + workflow);
    Objects.requireNonNull(rules, "rules");
    if (rules.isEmpty())
      throw new IllegalArgumentException(
          "Credential-use policy for " + workflow + " has no rules: delete it instead");
    var seen = new HashSet<String>();
    for (Rule rule : rules) {
      Objects.requireNonNull(rule, "rule");
      for (Operation operation : rule.operations()) {
        String key = rule.credential() + " " + rule.use() + " " + operation;
        if (!seen.add(key))
          throw new IllegalArgumentException(
              "Credential-use policy for "
                  + workflow
                  + " grants "
                  + rule.credential()
                  + " for "
                  + rule.use()
                  + " on "
                  + operation.document()
                  + "#"
                  + operation.operationId()
                  + " twice");
      }
    }
    this.apiVersion = apiVersion;
    this.kind = kind;
    this.workflow = workflow;
    this.rules = List.copyOf(rules);
  }

  /**
   * One credential, one purpose, and the operations it may be used for.
   *
   * @param credential the credential's reference name, as a workflow's {@code authentication}
   *     names it
   */
  public record Rule(String credential, CredentialUse use, List<Operation> operations) {
    @JsonCreator
    public Rule(
        @JsonProperty(value = "credential", required = true) String credential,
        @JsonProperty(value = "use", required = true) CredentialUse use,
        @JsonProperty(value = "operations", required = true) List<Operation> operations) {
      if (credential == null || !CREDENTIAL.matcher(credential).matches())
        throw new IllegalArgumentException(
            "Credential-use rule must name a credential reference, not " + credential);
      Objects.requireNonNull(use, "use");
      Objects.requireNonNull(operations, "operations");
      if (operations.isEmpty())
        throw new IllegalArgumentException(
            "Credential-use rule for " + credential + " names no operation");
      operations.forEach(operation -> Objects.requireNonNull(operation, "operation"));
      this.credential = credential;
      this.use = use;
      this.operations = List.copyOf(operations);
    }
  }

  /**
   * One operation of the workflow's own bundle.
   *
   * @param document the contract's file name in the bundle, as in {@code
   *     @BUNDLE_DID@/selfsame.openapi.yaml}
   * @param operationId the OpenAPI {@code operationId}, or {@code package.Service/Method} for a
   *     gRPC method
   */
  public record Operation(String document, String operationId) {
    @JsonCreator
    public Operation(
        @JsonProperty(value = "document", required = true) String document,
        @JsonProperty(value = "operation_id", required = true) String operationId) {
      if (document == null || !DOCUMENT.matcher(document).matches())
        throw new IllegalArgumentException(
            "Credential-use operation must name a bundle document by file name, not " + document);
      if (operationId == null
          || !(OPENAPI_OPERATION_ID.matcher(operationId).matches()
              || GRPC_METHOD.matcher(operationId).matches()))
        throw new IllegalArgumentException(
            "Credential-use operation must name an operationId or a gRPC method, not "
                + operationId);
      this.document = document;
      this.operationId = operationId;
    }

    @Override
    public String toString() {
      return document + "#" + operationId;
    }
  }
}
