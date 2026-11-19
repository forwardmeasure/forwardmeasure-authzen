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

import java.util.List;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * The AuthZEN resource of a credential-use question: the operation a step really calls, as its
 * pinned contract defines it. The publisher derives every field from the workflow and the
 * contract; nothing here is written by hand.
 *
 * @param bundle the bundle namespace whose document defines the operation
 * @param document the contract's file name in that bundle
 * @param documentSha256 the pinned digest of the contract
 * @param operationId the OpenAPI {@code operationId}, or {@code package.Service/Method}
 * @param method the HTTP method (POST for a gRPC method)
 * @param pathTemplate the contract's path template, relative to the service's base URL
 * @param queryParameters the names of the query parameters the operation declares, sorted
 */
public record DestinationOperation(
    OperationKind kind,
    String bundle,
    String document,
    String documentSha256,
    String operationId,
    String method,
    String pathTemplate,
    List<String> queryParameters) {
  private static final Pattern SHA256 = Pattern.compile("[0-9a-f]{64}");

  public DestinationOperation {
    Objects.requireNonNull(kind, "kind");
    if (bundle == null || !CredentialUsePolicy.NAME.matcher(bundle).matches())
      throw new IllegalArgumentException("Operation bundle required, not " + bundle);
    // The policy's own validation of a document and operation reference applies here too.
    new CredentialUsePolicy.Operation(document, operationId);
    if (documentSha256 == null || !SHA256.matcher(documentSha256).matches())
      throw new IllegalArgumentException("Pinned contract digest required for " + document);
    if (method == null || !method.matches("[A-Z]+"))
      throw new IllegalArgumentException("Uppercase HTTP method required, not " + method);
    if (pathTemplate == null || !pathTemplate.startsWith("/"))
      throw new IllegalArgumentException("Absolute path template required, not " + pathTemplate);
    queryParameters = List.copyOf(Objects.requireNonNull(queryParameters, "queryParameters"));
    if (!queryParameters.stream().sorted().distinct().toList().equals(queryParameters))
      throw new IllegalArgumentException("Query parameter names must be sorted and distinct");
  }

  /** The policy reference this operation answers to. */
  public CredentialUsePolicy.Operation reference() {
    return new CredentialUsePolicy.Operation(document, operationId);
  }

  /** The AuthZEN resource id: the document in its bundle and the operation. */
  public String resourceId() {
    return bundle + "/" + document + "#" + operationId;
  }
}
