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

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.UUID;

/** Policies from the test resources, and questions about Selfsame's entity-resolution workflow. */
final class Policies {
  static final String NAMESPACE = "forwardmeasure-agent-ensemble-selfsame";
  static final String WORKFLOW = NAMESPACE + "-entity-resolution";
  static final UUID TENANT = UUID.fromString("3f1b8a52-6c0e-4c4f-9a43-1d2b9e8f7a10");
  static final String SHA = "a".repeat(64);
  static final String CONTRACT_SHA = "b".repeat(64);
  static final String PLATFORM = "forwardmeasure-platform";
  static final java.util.Map<String, String> BUNDLES =
      java.util.Map.of("selfsame", NAMESPACE, "platform", PLATFORM);

  private Policies() {}

  static String resource(String name) {
    try (InputStream in = Policies.class.getResourceAsStream("/credential-policy/" + name)) {
      if (in == null) throw new IllegalStateException("Missing test resource " + name);
      return new String(in.readAllBytes(), StandardCharsets.UTF_8);
    } catch (IOException failure) {
      throw new UncheckedIOException(failure);
    }
  }

  static CredentialUsePolicySet set(String... names) {
    return CredentialUsePolicySet.read(
        java.util.Arrays.stream(names)
            .map(name -> new CredentialUsePolicySet.Document(name, resource(name)))
            .toList(),
        BUNDLES);
  }

  /** A step by its name, at a task path that names it (each name a do-list entry). */
  static WorkflowStep step(String workflowName, String stepName) {
    return new WorkflowStep(
        NAMESPACE,
        workflowName,
        UUID.fromString("6b0c6f0e-2a8e-4f4e-8f69-0d2e4b8f1a10"),
        UUID.fromString("0d6f0f3a-6a43-4c5b-9a2b-3f3b8f6c2f11"),
        SHA,
        stepName,
        "/do/0/" + String.join("/do/0/", stepName.split("/")));
  }

  static DestinationOperation operation(
      String bundle, String operationId, String method, String pathTemplate) {
    return new DestinationOperation(
        OperationKind.OPENAPI_OPERATION,
        bundle,
        "selfsame.openapi.yaml",
        CONTRACT_SHA,
        operationId,
        method,
        pathTemplate,
        List.of());
  }

  static CredentialUseQuestion claim(String stepName) {
    return new CredentialUseQuestion(
        TENANT,
        step(WORKFLOW, stepName),
        "selfsame-service",
        CredentialUse.AUTHENTICATION,
        operation(
            NAMESPACE,
            "claimResolutionRunCandidate",
            "POST",
            "/runs/{run_id}/candidates/{candidate_id}/claim"));
  }
}
