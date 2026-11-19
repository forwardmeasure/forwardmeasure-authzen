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
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * The tenant's sandbox policy, as far as credentials go: one scope per credential a sandbox run may
 * use, as execution management holds it (WorkflowSandboxPolicy credential_scopes). A sandbox
 * revision or run is decided by this, not by the product's approved rules: a credential with no
 * scope is never used, a read scope allows GET and HEAD and the POST operations it names, and a
 * write scope allows every operation (it reaches only the tenant's sandbox data set).
 *
 * @param credentialScopes the tenant's scopes, at most one per credential
 */
public record SandboxPolicy(List<Scope> credentialScopes) {
  public SandboxPolicy {
    credentialScopes = List.copyOf(Objects.requireNonNull(credentialScopes, "credentialScopes"));
    if (credentialScopes.stream().map(Scope::credential).distinct().count()
        != credentialScopes.size())
      throw new IllegalArgumentException("A sandbox policy has one scope per credential");
  }

  /** What a sandbox credential scope allows. */
  public enum Access {
    READ,
    WRITE
  }

  /** One credential's sandbox scope. */
  public record Scope(String credential, Access access, List<ReadOperation> readOperations) {
    public Scope {
      if (credential == null || credential.isBlank())
        throw new IllegalArgumentException("A sandbox scope names its credential");
      Objects.requireNonNull(access, "access");
      readOperations = List.copyOf(Objects.requireNonNull(readOperations, "readOperations"));
      if (access == Access.WRITE && !readOperations.isEmpty())
        throw new IllegalArgumentException("A write scope names no read operations");
    }
  }

  /**
   * A POST operation that only reads, by its method and the path it is called at: a {@code {name}}
   * or {@code *} segment matches any one segment, and a trailing {@code /**} any rest of the path.
   */
  public record ReadOperation(String method, String path) {
    private static final Pattern WILDCARD = Pattern.compile("\\{[^/{}]+\\}|\\*");

    public ReadOperation {
      if (method == null || !method.matches("[A-Z]+"))
        throw new IllegalArgumentException("Uppercase HTTP method required, not " + method);
      if (path == null || !path.startsWith("/"))
        throw new IllegalArgumentException("Absolute path required, not " + path);
    }

    /**
     * Whether this read operation is the operation with this method and path template. The path is
     * where the operation is called, so it may begin with the service's base path: some tail of it
     * must match the template from its start, segment by segment (a wildcard matching any one
     * segment, a literal only itself), and cover the whole template unless the path ends in {@code
     * /**}.
     */
    boolean names(String method, String pathTemplate) {
      if (!this.method.equals(method.toUpperCase(Locale.ROOT))) return false;
      String[] path = this.path.substring(1).split("/", -1);
      boolean rest = path.length > 0 && path[path.length - 1].equals("**");
      int fixed = rest ? path.length - 1 : path.length;
      String[] template = pathTemplate.substring(1).split("/", -1);
      for (int base = 0; base <= fixed; base++) {
        int length = fixed - base;
        if (rest ? length > template.length : length != template.length) continue;
        boolean matches = true;
        for (int i = 0; i < length && matches; i++) {
          String segment = path[base + i];
          matches = WILDCARD.matcher(segment).matches() || segment.equals(template[i]);
        }
        if (matches) return true;
      }
      return false;
    }
  }
}
