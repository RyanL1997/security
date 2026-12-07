/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */
package org.opensearch.security.auditlog.impl;

import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

import org.opensearch.wlm.WorkloadGroupActionNotifier;

/**
 * Consumes the node-local {@link WorkloadGroupActionNotifier} and keeps a short, bounded history of
 * recent workload management actions so the PPL completion filter can attach WLM detail to the one
 * {@code QUERY_COMPLETED} record it writes.
 *
 * <p>This replaces the stand-alone {@code WorkloadManagementAuditListener} write path for the POC:
 * the filter now owns the single record, so the notifier is consumed only to correlate, never to
 * write a second record.</p>
 *
 * <p><b>Correlation is by workload group and time window, not by task id.</b> The notifier's
 * cancellation event carries the cancelled child {@code SearchTask} id, not the {@code PPLQueryTask}
 * the filter is handed (core {@code WorkloadGroupActionNotifier.notifyCancelled}), so the filter
 * cannot join on task id. For a single query in flight this is exact; concurrent queries sharing a
 * workload group would need the parent/child task mapping core does not expose here.</p>
 */
public final class QueryCompletionWlmTracker implements AutoCloseable {

    private static final long RETENTION_NANOS = TimeUnit.SECONDS.toNanos(60);

    private final WorkloadGroupActionNotifier notifier;
    private final Consumer<WorkloadGroupActionNotifier.Action> listener = this::onAction;
    private final ConcurrentLinkedDeque<Timed> recent = new ConcurrentLinkedDeque<>();

    private record Timed(long nanoTime, WorkloadGroupActionNotifier.Action action) {}

    public QueryCompletionWlmTracker(WorkloadGroupActionNotifier notifier) {
        this.notifier = notifier;
        notifier.addListener(listener);
    }

    private void onAction(WorkloadGroupActionNotifier.Action action) {
        long now = System.nanoTime();
        recent.addLast(new Timed(now, action));
        prune(now);
    }

    private void prune(long now) {
        Timed head;
        while ((head = recent.peekFirst()) != null && now - head.nanoTime() > RETENTION_NANOS) {
            recent.pollFirst();
        }
    }

    /**
     * The most recent WLM action recorded at or after {@code sinceNanos} whose workload group matches
     * {@code workloadGroupId} (any group when that is null), or null when none matched. Returns the
     * last match in insertion order, i.e. the most recent.
     */
    public WorkloadGroupActionNotifier.Action findSince(long sinceNanos, String workloadGroupId) {
        WorkloadGroupActionNotifier.Action match = null;
        for (Timed t : recent) {
            if (t.nanoTime() >= sinceNanos
                && (workloadGroupId == null || workloadGroupId.equals(t.action().workloadGroupId()))) {
                match = t.action();
            }
        }
        return match;
    }

    @Override
    public void close() {
        notifier.removeListener(listener);
        recent.clear();
    }
}
