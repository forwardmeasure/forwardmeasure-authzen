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

import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import com.fasterxml.jackson.dataformat.yaml.YAMLMapper;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Every product's credential-use policies, as the PDP holds them: one policy per full workflow
 * name, and a version that changes whenever any rule changes (and only then). A set is built whole
 * or not at all: one invalid document refuses the whole set, naming the document.
 */
public final class CredentialUsePolicySet {
  private static final YAMLMapper YAML =
      YAMLMapper.builder(new YAMLFactory())
          .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
          .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
          .enable(DeserializationFeature.FAIL_ON_NULL_CREATOR_PROPERTIES)
          .enable(DeserializationFeature.FAIL_ON_MISSING_CREATOR_PROPERTIES)
          .build();

  /**
   * One policy document as deployed.
   *
   * @param workflowNamespace the namespace of the bundle the policy's workflow is published in; the
   *     deployment supplies it, as it does for the bundle's own workflows
   * @param source where the document came from (a ConfigMap and key, or a file), for refusals
   * @param yaml the document
   */
  public record Document(String workflowNamespace, String source, String yaml) {
    public Document {
      if (workflowNamespace == null
          || !CredentialUsePolicy.NAME.matcher(workflowNamespace).matches())
        throw new IllegalArgumentException(
            "Workflow namespace required for credential-use policy " + source);
      if (source == null || source.isBlank())
        throw new IllegalArgumentException("Credential-use policy source required");
      Objects.requireNonNull(yaml, "yaml");
    }
  }

  private final Map<String, CredentialUsePolicy> byWorkflow;
  private final String version;

  private CredentialUsePolicySet(Map<String, CredentialUsePolicy> byWorkflow) {
    this.byWorkflow = Map.copyOf(byWorkflow);
    this.version = digest(byWorkflow);
  }

  /**
   * Reads and validates every document.
   *
   * @throws IllegalArgumentException naming the document that is invalid, or the two documents that
   *     both govern one workflow
   */
  public static CredentialUsePolicySet read(List<Document> documents) {
    Map<String, CredentialUsePolicy> byWorkflow = new LinkedHashMap<>();
    Map<String, String> sources = new LinkedHashMap<>();
    for (Document document : List.copyOf(documents)) {
      CredentialUsePolicy policy;
      try {
        policy = YAML.readValue(document.yaml(), CredentialUsePolicy.class);
      } catch (Exception invalid) {
        throw new IllegalArgumentException(
            "Credential-use policy " + document.source() + " is invalid: " + rootMessage(invalid),
            invalid);
      }
      if (policy == null)
        throw new IllegalArgumentException(
            "Credential-use policy " + document.source() + " is empty");
      String workflow = document.workflowNamespace() + "-" + policy.workflow();
      String previous = sources.putIfAbsent(workflow, document.source());
      if (previous != null)
        throw new IllegalArgumentException(
            "Credential-use policies "
                + previous
                + " and "
                + document.source()
                + " both govern workflow "
                + workflow);
      byWorkflow.put(workflow, policy);
    }
    return new CredentialUsePolicySet(byWorkflow);
  }

  /** The policy of the workflow with this full name. */
  public Optional<CredentialUsePolicy> forWorkflow(String workflowName) {
    return Optional.ofNullable(byWorkflow.get(workflowName));
  }

  /** The full names of the workflows that have a policy. */
  public Set<String> workflows() {
    return byWorkflow.keySet();
  }

  /**
   * The SHA-256 of the canonical rules: one line per (workflow, credential, use, operation),
   * sorted, so formatting, ordering and comments never change it.
   */
  public String version() {
    return version;
  }

  private static String digest(Map<String, CredentialUsePolicy> byWorkflow) {
    List<String> lines = new ArrayList<>();
    byWorkflow.forEach(
        (workflow, policy) ->
            policy
                .rules()
                .forEach(
                    rule ->
                        rule.operations()
                            .forEach(
                                operation ->
                                    lines.add(
                                        String.join(
                                            "\t",
                                            workflow,
                                            rule.credential(),
                                            rule.use().name(),
                                            operation.document(),
                                            operation.operationId())))));
    lines.sort(null);
    try {
      MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
      for (String line : lines) sha256.update((line + "\n").getBytes(StandardCharsets.UTF_8));
      return HexFormat.of().formatHex(sha256.digest());
    } catch (NoSuchAlgorithmException impossible) {
      throw new IllegalStateException("The JDK has no SHA-256", impossible);
    }
  }

  private static String rootMessage(Throwable failure) {
    Throwable cause = failure;
    while (cause.getCause() != null && cause.getCause() != cause) cause = cause.getCause();
    return cause.getMessage() == null ? cause.getClass().getName() : cause.getMessage();
  }
}
