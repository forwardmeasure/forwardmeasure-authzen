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
package com.forwardmeasure.authzen.credential.api;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import com.forwardmeasure.platform.api.contracts.OpenApiNullability;
import java.io.InputStream;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * The credential-use PDP's document keeps the platform's null rule (OpenApiNullability): an
 * optional property may be null, a required one never.
 */
class OpenApiNullabilityTest {
  private static final ObjectMapper YAML = new ObjectMapper(new YAMLFactory());

  @Test
  void keepsTheNullRule() throws Exception {
    String file = "/META-INF/openapi/authzen-credential-use.openapi.yaml";
    try (InputStream in = OpenApiNullabilityTest.class.getResourceAsStream(file)) {
      assertEquals(List.of(), OpenApiNullability.violations(YAML.readTree(in)), file);
    }
  }
}
