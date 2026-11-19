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
package com.forwardmeasure.authzen.credential.policies;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.forwardmeasure.authzen.credential.CredentialUsePolicySet;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** The products' policies load whole under the platform's own bundle aliases. */
class ProductCredentialPoliciesTest {
  /** The platform's workflow namespaces (forwardmeasure-platform shared/common.yaml.gotmpl). */
  static final Map<String, String> BUNDLES =
      Map.of(
          "entity-intelligence", "entity-intelligence",
          "indexical", "indexical",
          "selfsame", "selfsame",
          "nexograph", "nexograph",
          "agent-ensemble", "agent-ensemble",
          "decision-engine", "decision-engine",
          "platform", "platform");

  @Test
  void everyProductWorkflowHasItsPolicy() {
    var set = CredentialUsePolicySet.readClasspath(getClass().getClassLoader(), BUNDLES);

    assertEquals(
        Set.of(
            "selfsame-entity-resolution",
            "nexograph-activity-graph",
            "agent-ensemble-graph-rebuild",
            "indexical-document-evidence-extraction",
            "entity-intelligence-adhoc-screening",
            "entity-intelligence-reference-population-delta-apply",
            "entity-intelligence-correlated-sources-ingestion",
            "entity-intelligence-extraction-delivery",
            "entity-intelligence-resolution-auto-match",
            "entity-intelligence-resolution-application",
            "decision-engine-evaluate-decision"),
        set.workflows());
    assertTrue(set.version().matches("[0-9a-f]{64}"));
  }
}
