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

import java.util.regex.Pattern;

/**
 * What the names of a credential-use question may be: a workflow namespace or name, a step name, a
 * bundle document and an operation (an OpenAPI operationId or a gRPC method). One definition for
 * every question, and for the decision-engine rulesets that answer them.
 */
public final class CredentialUseNames {
  /** A workflow namespace or name, or a bundle's workflow namespace. */
  public static final Pattern NAME = Pattern.compile("[a-z][a-z0-9]*(?:-[a-z0-9]+)*");

  /** A step name: task names joined with {@code /}; no segment is a bare index. */
  public static final Pattern STEP_NAME =
      Pattern.compile(
          "[A-Za-z0-9_.-]*[A-Za-z_.-][A-Za-z0-9_.-]*(/[A-Za-z0-9_.-]*[A-Za-z_.-][A-Za-z0-9_.-]*)*");

  public static final Pattern DOCUMENT = Pattern.compile("[A-Za-z0-9][A-Za-z0-9_.-]*");
  public static final Pattern OPENAPI_OPERATION_ID = Pattern.compile("[A-Za-z_][A-Za-z0-9_.-]*");
  public static final Pattern GRPC_METHOD =
      Pattern.compile("[A-Za-z_][A-Za-z0-9_]*(\\.[A-Za-z_][A-Za-z0-9_]*)*/[A-Za-z_][A-Za-z0-9_]*");

  private CredentialUseNames() {}

  /**
   * @throws IllegalArgumentException naming what is wrong with an operation reference
   */
  public static void requireOperation(String bundle, String document, String operationId) {
    if (bundle == null || !NAME.matcher(bundle).matches())
      throw new IllegalArgumentException(
          "A credential-use operation must name a bundle, not " + bundle);
    if (document == null || !DOCUMENT.matcher(document).matches())
      throw new IllegalArgumentException(
          "A credential-use operation must name a bundle document by file name, not " + document);
    if (operationId == null
        || !(OPENAPI_OPERATION_ID.matcher(operationId).matches()
            || GRPC_METHOD.matcher(operationId).matches()))
      throw new IllegalArgumentException(
          "A credential-use operation must name an operationId or a gRPC method, not "
              + operationId);
  }
}
