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
package com.forwardmeasure.authzen.credential.pdp;

import com.forwardmeasure.authzen.credential.CredentialUseEvaluator;
import com.forwardmeasure.authzen.credential.CredentialUsePolicySet;
import java.util.LinkedHashMap;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The PDP's policies: every product policy this image carries (forwardmeasure-authzen-credential-
 * policies), with the deployment's bundle aliases. Required configuration: a policy set that does
 * not load stops the service from starting, naming the document.
 */
public final class CredentialUsePdp {
  private static final Logger LOG = LoggerFactory.getLogger(CredentialUsePdp.class);

  /** The configuration key every host reads the bundle aliases from. */
  public static final String BUNDLES_PROPERTY = "forwardmeasure.authzen.credential-pdp.bundles";

  private CredentialUsePdp() {}

  /**
   * The bundle aliases as every host's configuration states them: {@code alias=namespace} pairs,
   * comma-separated ({@code selfsame=selfsame,platform=platform}).
   *
   * @throws IllegalArgumentException naming the pair that is malformed or repeated
   */
  public static Map<String, String> bundles(String configured) {
    if (configured == null || configured.isBlank())
      throw new IllegalArgumentException(BUNDLES_PROPERTY + " is required");
    Map<String, String> bundles = new LinkedHashMap<>();
    for (String pair : configured.split(",")) {
      String[] parts = pair.trim().split("=", -1);
      if (parts.length != 2 || parts[0].isBlank() || parts[1].isBlank())
        throw new IllegalArgumentException(
            BUNDLES_PROPERTY + " holds " + pair.trim() + ", not alias=namespace");
      if (bundles.putIfAbsent(parts[0].trim(), parts[1].trim()) != null)
        throw new IllegalArgumentException(
            BUNDLES_PROPERTY + " names bundle alias " + parts[0].trim() + " twice");
    }
    return Map.copyOf(bundles);
  }

  /**
   * @param bundles every bundle alias the policies name, mapped to its workflow namespace
   * @throws IllegalArgumentException naming what is wrong when the policies do not load
   */
  public static CredentialUseEvaluator evaluator(Map<String, String> bundles) {
    if (bundles == null || bundles.isEmpty())
      throw new IllegalArgumentException(
          "The credential-use PDP needs the deployment's bundle aliases"
              + " (forwardmeasure.authzen.credential-pdp.bundles)");
    var policies =
        CredentialUsePolicySet.readClasspath(CredentialUsePdp.class.getClassLoader(), bundles);
    LOG.info(
        "Credential-use PDP serves policy version {} for {} workflows",
        policies.version(),
        policies.workflows().size());
    return new CredentialUseEvaluator(policies);
  }
}
