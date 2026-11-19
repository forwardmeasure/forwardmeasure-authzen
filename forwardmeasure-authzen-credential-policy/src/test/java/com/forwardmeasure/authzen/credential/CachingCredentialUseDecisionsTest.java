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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.forwardmeasure.authzen.AuthorizationUnavailableException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class CachingCredentialUseDecisionsTest {
  private static final Duration TTL = Duration.ofMinutes(5);
  private static final String CLAIM_STEP =
      "/do/2/scoreCandidates/do/0/score/function/0/resolveCandidate/do/2/claim/try/0/claimCandidate"
          + "/function/0/claimResolutionRunCandidate/try/0/request";

  /** A clock the test moves. */
  private static final class MovingClock extends Clock {
    private Instant now = Instant.parse("2026-11-19T08:00:00Z");

    void advance(Duration by) {
      now = now.plus(by);
    }

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now;
    }
  }

  /** The real evaluator, counting the questions it is asked; it can be made unreachable. */
  private static final class CountingSource implements CredentialUseDecisions {
    private final CredentialUseEvaluator evaluator =
        new CredentialUseEvaluator(Policies.set("entity-resolution.yaml"));
    final List<List<CredentialUseQuestion>> asked = new ArrayList<>();
    boolean unreachable;
    boolean answersShort;

    @Override
    public List<CredentialUseDecision> decide(List<CredentialUseQuestion> questions) {
      asked.add(List.copyOf(questions));
      if (unreachable) throw new AuthorizationUnavailableException("PDP is unreachable");
      var decisions = evaluator.decide(questions);
      return answersShort ? decisions.subList(0, decisions.size() - 1) : decisions;
    }
  }

  private final MovingClock clock = new MovingClock();
  private final CountingSource source = new CountingSource();
  private final CachingCredentialUseDecisions cache =
      new CachingCredentialUseDecisions(source, TTL, 100, clock);

  @Test
  void answersFromTheCacheWithinTheTimeToLive() {
    var claim = Policies.claim(CLAIM_STEP);

    assertEquals(CredentialUseDecision.permit(), cache.decide(claim));
    clock.advance(TTL.minusSeconds(1));
    assertEquals(CredentialUseDecision.permit(), cache.decide(claim));

    assertEquals(List.of(List.of(claim)), source.asked);
  }

  @Test
  void asksAgainOnceTheTimeToLiveHasPassed() {
    var claim = Policies.claim(CLAIM_STEP);

    cache.decide(claim);
    clock.advance(TTL);
    cache.decide(claim);

    assertEquals(2, source.asked.size());
  }

  @Test
  void asksOnlyForTheQuestionsItDoesNotHoldAndKeepsTheOrder() {
    var cached = Policies.claim(CLAIM_STEP);
    var fresh = Policies.claim("/do/9/other/function/0/claimResolutionRunCandidate/try/0/request");
    cache.decide(cached);

    var decisions = cache.decide(List.of(fresh, cached, fresh));

    assertEquals(List.of(List.of(cached), List.of(fresh)), source.asked);
    assertEquals(3, decisions.size());
  }

  @Test
  void cachesDenialsToo() {
    var claim = Policies.claim(CLAIM_STEP);
    var denied =
        new CredentialUseQuestion(
            claim.tenantId(), claim.step(), "selfsame-admin", claim.use(), claim.operation());

    assertEquals(false, cache.decide(denied).permitted());
    assertEquals(false, cache.decide(denied).permitted());
    assertEquals(1, source.asked.size());
  }

  @Test
  void failsClosedWhenTheSourceIsUnreachableAndTheDecisionHasExpired() {
    var claim = Policies.claim(CLAIM_STEP);
    cache.decide(claim);
    clock.advance(TTL.plusSeconds(1));
    source.unreachable = true;

    var failure =
        assertThrows(AuthorizationUnavailableException.class, () -> cache.decide(claim));

    assertEquals("PDP is unreachable", failure.getMessage());
  }

  @Test
  void failsClosedWhenTheSourceAnswersTooFewDecisions() {
    source.answersShort = true;
    var claim = Policies.claim(CLAIM_STEP);

    var failure =
        assertThrows(AuthorizationUnavailableException.class, () -> cache.decide(claim));

    assertEquals(
        "Credential-use decision source answered 0 decisions for 1 questions",
        failure.getMessage());
    // Nothing was cached from the unusable answer.
    source.answersShort = false;
    assertSame(true, cache.decide(claim).permitted());
    assertEquals(2, source.asked.size());
  }

  @Test
  void refusesAMissingOrNonPositiveTimeToLive() {
    assertThrows(
        IllegalArgumentException.class,
        () -> new CachingCredentialUseDecisions(source, Duration.ZERO, 100, clock));
    assertThrows(
        IllegalArgumentException.class,
        () -> new CachingCredentialUseDecisions(source, TTL, 0, clock));
  }
}
