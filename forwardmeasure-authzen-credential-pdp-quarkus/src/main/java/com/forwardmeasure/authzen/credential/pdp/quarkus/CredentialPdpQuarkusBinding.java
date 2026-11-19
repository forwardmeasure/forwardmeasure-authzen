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
package com.forwardmeasure.authzen.credential.pdp.quarkus;

import com.forwardmeasure.authzen.credential.CredentialUseEvaluator;
import com.forwardmeasure.authzen.credential.pdp.CredentialUsePdp;
import io.quarkus.runtime.StartupEvent;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.enterprise.inject.Produces;
import jakarta.inject.Singleton;
import org.eclipse.microprofile.config.inject.ConfigProperty;

/**
 * Quarkus composition root of the credential-use PDP - host integration only. RESTEasy Reactive
 * makes the shared resource a bean by its class's {@code @Path} and injects its constructor: the
 * evaluator produced here and {@link QuarkusCredentialUseCallers}. The startup observer loads the
 * policies when the service starts: a policy set that does not load stops it.
 */
@ApplicationScoped
public class CredentialPdpQuarkusBinding {

  @Produces
  @Singleton
  CredentialUseEvaluator credentialUseEvaluator(
      @ConfigProperty(name = CredentialUsePdp.BUNDLES_PROPERTY) String bundles) {
    return CredentialUsePdp.evaluator(CredentialUsePdp.bundles(bundles));
  }

  /** Loads the policies at startup, not at the first question. */
  void loadPoliciesAtStartup(@Observes StartupEvent started, CredentialUseEvaluator evaluator) {
    evaluator.policyVersion();
  }
}
