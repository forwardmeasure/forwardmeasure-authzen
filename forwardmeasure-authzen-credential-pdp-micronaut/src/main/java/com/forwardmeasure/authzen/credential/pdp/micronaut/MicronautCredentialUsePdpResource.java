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
package com.forwardmeasure.authzen.credential.pdp.micronaut;

import com.forwardmeasure.authzen.credential.pdp.CredentialUsePdp;
import com.forwardmeasure.authzen.credential.pdp.CredentialUsePdpResource;
import io.micronaut.context.annotation.Context;
import io.micronaut.context.annotation.Value;

/**
 * Micronaut compile-time discovery edge for the shared resource. {@code @Context}: built at
 * startup, so a policy set that does not load stops the service, as on Quarkus and Spring.
 * Authentication is required for its paths by the {@code intercept-url-map} in
 * application.properties; the resource then checks the caller's realm role.
 */
@Context
public class MicronautCredentialUsePdpResource extends CredentialUsePdpResource {
  public MicronautCredentialUsePdpResource(
      @Value("${" + CredentialUsePdp.BUNDLES_PROPERTY + "}") String bundles,
      MicronautCredentialUseCallers callers) {
    super(CredentialUsePdp.evaluator(CredentialUsePdp.bundles(bundles)), callers);
  }
}
