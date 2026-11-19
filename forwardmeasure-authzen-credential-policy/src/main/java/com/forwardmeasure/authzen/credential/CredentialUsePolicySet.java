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
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import com.fasterxml.jackson.dataformat.yaml.YAMLMapper;
import java.io.IOException;
import java.io.InputStream;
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
import java.util.TreeMap;

/**
 * Every product's credential-use policies, as the PDP holds them: one policy per full workflow
 * name, every bundle alias resolved to its workflow namespace, and a version that changes whenever
 * any rule or alias changes (and only then). A set is built whole or not at all: one invalid
 * document, or an alias the deployment does not map, refuses the whole set, naming the document.
 */
public final class CredentialUsePolicySet implements CredentialUsePolicies {
  /** Where a classpath holds its policies' index: {@code policies:} lists each resource. */
  public static final String INDEX = "META-INF/credential-policies/index.yaml";

  private static final YAMLMapper YAML =
      YAMLMapper.builder(new YAMLFactory())
          .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
          .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
          .enable(DeserializationFeature.FAIL_ON_NULL_CREATOR_PROPERTIES)
          .enable(DeserializationFeature.FAIL_ON_MISSING_CREATOR_PROPERTIES)
          .build();

  /**
   * One policy document.
   *
   * @param source where the document came from (a classpath resource or a file), for refusals
   * @param yaml the document
   */
  public record Document(String source, String yaml) {
    public Document {
      if (source == null || source.isBlank())
        throw new IllegalArgumentException("Credential-use policy source required");
      Objects.requireNonNull(yaml, "yaml");
    }
  }

  /** A classpath's policy index. */
  private record Index(List<String> policies) {
    @JsonCreator
    Index(@JsonProperty(value = "policies", required = true) List<String> policies) {
      this.policies = List.copyOf(Objects.requireNonNull(policies, "policies"));
    }
  }

  private final Map<String, CredentialUsePolicy> byWorkflow;
  private final Map<String, String> bundles;
  private final String version;

  private CredentialUsePolicySet(
      Map<String, CredentialUsePolicy> byWorkflow, Map<String, String> bundles) {
    this.byWorkflow = Map.copyOf(byWorkflow);
    this.bundles = Map.copyOf(bundles);
    this.version = digest(this.byWorkflow, this.bundles);
  }

  /**
   * Reads and validates every document.
   *
   * @param bundles every bundle alias a policy may name, mapped to its workflow namespace, as the
   *     deployment's bundle aliases are
   * @throws IllegalArgumentException naming the document that is invalid or names an alias {@code
   *     bundles} does not map, or the two documents that both govern one workflow
   */
  public static CredentialUsePolicySet read(List<Document> documents, Map<String, String> bundles) {
    Map<String, String> aliases = Map.copyOf(Objects.requireNonNull(bundles, "bundles"));
    aliases.forEach(
        (alias, namespace) -> {
          if (!CredentialUsePolicy.NAME.matcher(alias).matches()
              || !CredentialUsePolicy.NAME.matcher(namespace).matches())
            throw new IllegalArgumentException(
                "Bundle alias " + alias + " must map to a workflow namespace, not " + namespace);
        });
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
      requireAlias(aliases, policy.bundle(), document);
      for (CredentialUsePolicy.Rule rule : policy.rules())
        requireAlias(aliases, rule.operation().bundle(), document);
      String workflow = aliases.get(policy.bundle()) + "-" + policy.workflow();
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
    return new CredentialUsePolicySet(byWorkflow, aliases);
  }

  /**
   * Reads every policy a classpath's {@value #INDEX} lists.
   *
   * @throws IllegalArgumentException when the index or a policy it lists is missing or invalid
   */
  public static CredentialUsePolicySet readClasspath(
      ClassLoader classLoader, Map<String, String> bundles) {
    Objects.requireNonNull(classLoader, "classLoader");
    Index index;
    try {
      index = YAML.readValue(resource(classLoader, INDEX), Index.class);
    } catch (IOException invalid) {
      throw new IllegalArgumentException(
          "Credential-use policy index " + INDEX + " is invalid: " + rootMessage(invalid), invalid);
    }
    String base = INDEX.substring(0, INDEX.lastIndexOf('/') + 1);
    List<Document> documents = new ArrayList<>();
    for (String name : index.policies())
      documents.add(new Document(base + name, resource(classLoader, base + name)));
    return read(documents, bundles);
  }

  /** The policy of the workflow with this full name. */
  public Optional<CredentialUsePolicy> forWorkflow(String workflowName) {
    return Optional.ofNullable(byWorkflow.get(workflowName));
  }

  @Override
  public Optional<ApprovedPolicy> approved(String workflowName) {
    return forWorkflow(workflowName)
        .map(
            policy -> {
              List<ApprovedRule> rules = new ArrayList<>();
              for (CredentialUsePolicy.Rule rule : policy.rules())
                for (String step : rule.steps())
                  rules.add(
                      new ApprovedRule(
                          step,
                          rule.credential(),
                          rule.use(),
                          bundles.get(rule.operation().bundle()),
                          rule.operation().document(),
                          rule.operation().operationId()));
              return new ApprovedPolicy(workflowName, version, policy.regenerate(), rules);
            });
  }

  /** The full names of the workflows that have a policy. */
  public Set<String> workflows() {
    return byWorkflow.keySet();
  }

  /** The workflow namespace a bundle alias names. */
  public Optional<String> namespace(String alias) {
    return Optional.ofNullable(bundles.get(alias));
  }

  /**
   * The SHA-256 of the canonical rules, with every alias resolved: one line per (workflow, step,
   * credential, use, operation), sorted, so formatting, ordering and comments never change it.
   */
  @Override
  public String version() {
    return version;
  }

  private static void requireAlias(Map<String, String> aliases, String alias, Document document) {
    if (!aliases.containsKey(alias))
      throw new IllegalArgumentException(
          "Credential-use policy "
              + document.source()
              + " names bundle "
              + alias
              + ", which the deployment does not map to a workflow namespace");
  }

  private static String resource(ClassLoader classLoader, String name) {
    try (InputStream in = classLoader.getResourceAsStream(name)) {
      if (in == null)
        throw new IllegalArgumentException("Credential-use policy resource " + name + " is absent");
      return new String(in.readAllBytes(), StandardCharsets.UTF_8);
    } catch (IOException unreadable) {
      throw new IllegalArgumentException(
          "Credential-use policy resource " + name + " cannot be read", unreadable);
    }
  }

  private static String digest(
      Map<String, CredentialUsePolicy> byWorkflow, Map<String, String> bundles) {
    List<String> lines = new ArrayList<>();
    new TreeMap<>(byWorkflow)
        .forEach(
            (workflow, policy) -> {
              for (CredentialUsePolicy.Rule rule : policy.rules())
                for (String step : rule.steps())
                  lines.add(
                      String.join(
                          "\t",
                          workflow,
                          step,
                          rule.credential(),
                          rule.use().name(),
                          bundles.get(rule.operation().bundle()),
                          rule.operation().document(),
                          rule.operation().operationId()));
            });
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
