/*
 * Licensed to the Apache Software Foundation (ASF) under one or more contributor license
 * agreements. See the NOTICE file distributed with this work for additional information regarding
 * copyright ownership. The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with the License. You may obtain a
 * copy of the License at https://www.apache.org/licenses/LICENSE-2.0 Unless required by applicable
 * law or agreed to in writing, software distributed under the License is distributed on an "AS IS"
 * BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License
 * for the specific language governing permissions and limitations under the License.
 */
package com.forwardmeasure.authzen.client;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.forwardmeasure.authzen.AuthorizationService;
import com.forwardmeasure.platform.retry.DependencyRetry;
import java.net.URI;
import java.net.http.HttpClient;
import java.time.Duration;

/**
 * Creates the fail-closed Keycloak AuthZEN adapter from one plain runtime setting set. Ported
 * verbatim from forwardmeasure-openworkflow's real {@code AuthzenAuthorizationFactory} - takes
 * plain arguments, not {@code @ConfigProperty}-annotated ones, so every consuming product's own
 * framework-binding module supplies its own config property names and calls this factory, rather
 * than this module knowing any product's config namespace.
 */
public final class AuthzenAuthorizationFactory {
  private AuthzenAuthorizationFactory() {}

  /**
   * The adapter, opening each connection to Keycloak within the platform's connect timeout this
   * process's environment gives ({@link DependencyRetry#configured()}); {@code requestTimeout}
   * bounds one decision or token request.
   *
   * @throws com.forwardmeasure.platform.retry.RetrySettingRefused naming the variable, when a value
   *     of the platform setting cannot be used
   */
  public static AuthorizationService create(
      ObjectMapper mapper,
      URI issuer,
      String clientId,
      String clientSecret,
      Duration requestTimeout,
      Duration decisionTtl,
      int maximumCacheEntries,
      String policyVersion) {
    return create(
        mapper,
        issuer,
        clientId,
        clientSecret,
        requestTimeout,
        decisionTtl,
        maximumCacheEntries,
        policyVersion,
        DependencyRetry.configured());
  }

  /**
   * The adapter, opening each connection to Keycloak within {@code retry.connectTimeout()}; {@code
   * requestTimeout} bounds one decision or token request. A decision Keycloak cannot give is
   * refused as {@link com.forwardmeasure.authzen.AuthorizationUnavailableException}, which the
   * caller answers as retryable.
   */
  public static AuthorizationService create(
      ObjectMapper mapper,
      URI issuer,
      String clientId,
      String clientSecret,
      Duration requestTimeout,
      Duration decisionTtl,
      int maximumCacheEntries,
      String policyVersion,
      DependencyRetry retry) {
    HttpClient client = httpClient(retry);
    String base = issuer.toString().replaceAll("/+$", "");
    var tokens =
        new OAuthClientCredentialsTokenSupplier(
            client,
            mapper,
            URI.create(base + "/protocol/openid-connect/token"),
            clientId,
            clientSecret,
            requestTimeout);
    return new AuthzenAuthorizationService(
        client,
        mapper,
        tokens,
        new AuthzenConfiguration(
            URI.create(base + "/authzen/access/v1/evaluation"),
            URI.create(base + "/authzen/access/v1/evaluations"),
            requestTimeout,
            decisionTtl,
            maximumCacheEntries,
            policyVersion));
  }

  /** An HTTP client that opens a connection within {@code retry.connectTimeout()}. */
  static HttpClient httpClient(DependencyRetry retry) {
    return HttpClient.newBuilder().connectTimeout(retry.connectTimeout()).build();
  }
}
