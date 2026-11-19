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

import com.forwardmeasure.authzen.credential.CredentialUsePolicySet;
import java.util.Map;

/**
 * The products' credential-use policies as the platform deploys them: every bundle alias is the
 * workflow namespace of the same name (forwardmeasure-platform shared/common.yaml.gotmpl
 * workflowNamespaces, which the PDP's release passes as its bundle aliases). Products' "grants
 * against real requests" tests evaluate their real workflows against exactly these.
 */
public final class ProductCredentialPolicies {
  /** The platform's workflow namespaces, each its own bundle alias. */
  public static final Map<String, String> PLATFORM_BUNDLES =
      Map.of(
          "entity-intelligence", "entity-intelligence",
          "indexical", "indexical",
          "selfsame", "selfsame",
          "nexograph", "nexograph",
          "agent-ensemble", "agent-ensemble",
          "decision-engine", "decision-engine",
          "platform", "platform");

  private ProductCredentialPolicies() {}

  /** Every product's policy, under the platform's bundle aliases. */
  public static CredentialUsePolicySet load() {
    return CredentialUsePolicySet.readClasspath(
        ProductCredentialPolicies.class.getClassLoader(), PLATFORM_BUNDLES);
  }
}
