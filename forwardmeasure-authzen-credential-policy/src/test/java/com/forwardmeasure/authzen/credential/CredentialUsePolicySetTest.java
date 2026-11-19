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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class CredentialUsePolicySetTest {
  @Test
  void readsAPolicyUnderItsFullWorkflowName() {
    var set = Policies.set("entity-resolution.yaml");

    assertEquals(java.util.Set.of(Policies.WORKFLOW), set.workflows());
    var policy = set.forWorkflow(Policies.WORKFLOW).orElseThrow();
    assertEquals("entity-resolution", policy.workflow());
    assertEquals(3, policy.rules().size());
    assertEquals(List.of("candidates"), policy.rules().getFirst().steps());
    assertEquals(
        new CredentialUsePolicy.Operation(
            "selfsame", "selfsame.openapi.yaml", "listResolutionRunCandidates"),
        policy.rules().getFirst().operation());
    // The approved view: one rule per step, every alias resolved.
    var approved = set.approved(Policies.WORKFLOW).orElseThrow();
    assertEquals("written by hand: a test fixture", approved.regenerate());
    assertEquals(set.version(), approved.policyVersion());
    assertEquals(
        new CredentialUsePolicies.ApprovedRule(
            "claim",
            "selfsame-service",
            CredentialUse.AUTHENTICATION,
            Policies.NAMESPACE,
            "selfsame.openapi.yaml",
            "claimResolutionRunCandidate"),
        approved.rules().get(1));
    assertTrue(set.forWorkflow("forwardmeasure-agent-ensemble-selfsame-other").isEmpty());
  }

  @Test
  void versionDependsOnTheRulesAloneNotTheirOrderOrLayout() {
    var original = Policies.set("entity-resolution.yaml");
    var reordered = Policies.set("entity-resolution-reordered.yaml");

    assertEquals(original.version(), reordered.version());
    assertTrue(original.version().matches("[0-9a-f]{64}"));
    var elsewhere =
        CredentialUsePolicySet.read(
            List.of(
                new CredentialUsePolicySet.Document(
                    "entity-resolution.yaml", Policies.resource("entity-resolution.yaml"))),
            java.util.Map.of("selfsame", "forwardmeasure-agent-ensemble-other"));
    assertNotEquals(original.version(), elsewhere.version());
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "unknown-field",
        "wrong-api-version",
        "no-rules",
        "duplicate-rule",
        "missing-operation-id",
        "unknown-use",
        "path-as-document",
        "positional-step",
        "unsorted-steps",
        "no-regenerate"
      })
  void refusesAnInvalidDocumentNamingIt(String name) {
    var refused =
        assertThrows(
            IllegalArgumentException.class, () -> Policies.set("invalid/" + name + ".yaml"));

    assertTrue(
        refused
            .getMessage()
            .startsWith("Credential-use policy invalid/" + name + ".yaml is invalid"),
        refused.getMessage());
  }

  @Test
  void anUnmappedBundleAliasIsNamed() {
    var refused =
        assertThrows(
            IllegalArgumentException.class, () -> Policies.set("invalid/unknown-bundle.yaml"));

    assertEquals(
        "Credential-use policy invalid/unknown-bundle.yaml names bundle unmapped, which the"
            + " deployment does not map to a workflow namespace",
        refused.getMessage());
  }

  @Test
  void refusesTwoPoliciesForOneWorkflow() {
    var refused =
        assertThrows(
            IllegalArgumentException.class,
            () -> Policies.set("entity-resolution.yaml", "entity-resolution-reordered.yaml"));

    assertEquals(
        "Credential-use policies entity-resolution.yaml and entity-resolution-reordered.yaml both"
            + " govern workflow "
            + Policies.WORKFLOW,
        refused.getMessage());
  }
}
