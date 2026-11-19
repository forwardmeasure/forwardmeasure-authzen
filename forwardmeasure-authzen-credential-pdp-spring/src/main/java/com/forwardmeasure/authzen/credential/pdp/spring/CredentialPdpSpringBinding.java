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
package com.forwardmeasure.authzen.credential.pdp.spring;

import com.forwardmeasure.authzen.credential.CredentialUseEvaluator;
import com.forwardmeasure.authzen.credential.pdp.CredentialUseCallers;
import com.forwardmeasure.authzen.credential.pdp.CredentialUsePdp;
import com.forwardmeasure.authzen.credential.pdp.CredentialUsePdpResource;
import com.forwardmeasure.authzen.credential.pdp.CredentialUsePolicyResource;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.jersey.autoconfigure.ResourceConfigCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Spring composition root of the credential-use PDP - host integration only. The shared resource is
 * registered into Jersey; Spring Security's resource server verifies the bearer token (issuer and
 * audience) on every path but health and metrics, and the resource checks the caller's realm role.
 * The resource bean loads the policies at startup: a policy set that does not load stops the
 * service.
 */
@Configuration(proxyBeanMethods = false)
public class CredentialPdpSpringBinding {

  @Bean
  CredentialUseCallers credentialUseCallers() {
    return new SpringCredentialUseCallers();
  }

  @Bean
  CredentialUseEvaluator credentialUseEvaluator(
      @Value("${" + CredentialUsePdp.BUNDLES_PROPERTY + "}") String bundles) {
    return CredentialUsePdp.evaluator(CredentialUsePdp.bundles(bundles));
  }

  @Bean
  CredentialUsePdpResource credentialUsePdpResource(
      CredentialUseEvaluator evaluator, CredentialUseCallers callers) {
    return new CredentialUsePdpResource(evaluator, callers);
  }

  @Bean
  CredentialUsePolicyResource credentialUsePolicyResource(
      CredentialUseEvaluator evaluator, CredentialUseCallers callers) {
    return new CredentialUsePolicyResource(evaluator, callers);
  }

  @Bean
  ResourceConfigCustomizer credentialPdpResourceConfigCustomizer(
      CredentialUsePdpResource resource, CredentialUsePolicyResource policies) {
    return config ->
        config.register(resource).register(policies).register(new JerseyObjectMapperResolver());
  }

  @Bean
  SecurityFilterChain credentialPdpSecurity(HttpSecurity http) throws Exception {
    return http.csrf(csrf -> csrf.disable())
        .authorizeHttpRequests(
            requests ->
                requests.requestMatchers("/actuator/**").permitAll().anyRequest().authenticated())
        .oauth2ResourceServer(resourceServer -> resourceServer.jwt(jwt -> {}))
        .build();
  }
}
