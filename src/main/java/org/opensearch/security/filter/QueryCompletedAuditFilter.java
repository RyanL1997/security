/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */
package org.opensearch.security.filter;

import java.util.IdentityHashMap;
import java.util.Set;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.action.ActionRequest;
import org.opensearch.action.support.ActionFilter;
import org.opensearch.action.support.ActionFilterChain;
import org.opensearch.action.support.ActionRequestMetadata;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.action.ActionResponse;
import org.opensearch.core.tasks.TaskCancelledException;
import org.opensearch.security.auditlog.AuditLog.Origin;
import org.opensearch.security.auditlog.impl.AuditCategory;
import org.opensearch.security.auditlog.impl.AuditLogImpl;
import org.opensearch.security.auditlog.impl.AuditMessage;
import org.opensearch.security.auditlog.impl.QueryCompletionWlmTracker;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.user.User;
import org.opensearch.tasks.CancellableTask;
import org.opensearch.tasks.Task;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.wlm.WorkloadGroupActionNotifier;

/**
 * Writes exactly one {@link AuditCategory#QUERY_COMPLETED} audit record per PPL query, in the shape
 * specified by audit-record-before-after.md §4.2. It is a Security-owned {@link ActionFilter} on the
 * PPL transport action {@code cluster:admin/opensearch/ppl}, ordered immediately after
 * {@code SecurityFilter} (which runs at {@link Integer#MIN_VALUE}), so it observes the terminal
 * outcome of every PPL query that security admits — including the no-search outcomes (analysis error,
 * empty fold, WLM rejection, child mapping-fetch denial) that a per-search listener never sees.
 *
 * <p><b>Classification order (design §7.1):</b> timeout, then workload management, then the generic
 * cancel reason, then an attributable security denial or engine error. A timeout cancels the query's
 * own task with a reason, so it must be tested before the generic cancel-reason check or it is
 * mislabelled {@code cancel_api}.</p>
 *
 * <p><b>Structural, not string-parsed, where possible.</b> The exception the filter sees on failure
 * is SQL's wrapped {@code ErrorReport}, but that type chains the original exception via the standard
 * {@link Throwable#getCause()} mechanism, so the structural cause (e.g.
 * {@link OpenSearchSecurityException}, {@link TaskCancelledException}, SQL's {@code QueryTimeoutException})
 * is reachable without parsing any message. The one message-derived fallback is the timeout check off
 * the task's cancel reason, used only when the structural {@code QueryTimeoutException} is absent.</p>
 */
public class QueryCompletedAuditFilter implements ActionFilter {

    private static final Logger log = LogManager.getLogger(QueryCompletedAuditFilter.class);

    static final String PPL_ACTION = "cluster:admin/opensearch/ppl";
    private static final String WORKLOAD_GROUP_ID_HEADER = "workloadGroupId";
    private static final String TIMEOUT_REASON_PREFIX = "Query execution timed out after ";
    private static final String QUERY_TIMEOUT_EXCEPTION = "org.opensearch.sql.opensearch.executor.QueryTimeoutException";

    // SecurityFilter.order() == Integer.MIN_VALUE, so this is the earliest an external filter can run:
    // strictly AFTER authorization, which is required for an audit filter.
    private static final int ORDER = Integer.MIN_VALUE + 1;

    private final AuditLogImpl auditLog;
    private final ClusterService clusterService;
    private final ThreadPool threadPool;
    private final QueryCompletionWlmTracker wlmTracker;

    public QueryCompletedAuditFilter(
        AuditLogImpl auditLog,
        ClusterService clusterService,
        ThreadPool threadPool,
        QueryCompletionWlmTracker wlmTracker
    ) {
        this.auditLog = auditLog;
        this.clusterService = clusterService;
        this.threadPool = threadPool;
        this.wlmTracker = wlmTracker;
    }

    @Override
    public int order() {
        return ORDER;
    }

    @Override
    public <Request extends ActionRequest, Response extends ActionResponse> void apply(
        Task task,
        String action,
        Request request,
        ActionRequestMetadata<Request, Response> actionRequestMetadata,
        ActionListener<Response> listener,
        ActionFilterChain<Request, Response> chain
    ) {
        if (!PPL_ACTION.equals(action)) {
            chain.proceed(task, action, request, listener);
            return;
        }

        final long startNanos = System.nanoTime();
        final ThreadContext tc = threadPool.getThreadContext();
        final User user = tc.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER);
        final String userName = user == null ? null : user.getName();
        final String workloadGroupId = tc.getHeader(WORKLOAD_GROUP_ID_HEADER);
        final String queryText = reflectString(request, "getRequest");
        final String path = reflectString(request, "getPath");

        ActionListener<Response> wrapped = new ActionListener<>() {
            @Override
            public void onResponse(Response response) {
                try {
                    listener.onResponse(response);
                } finally {
                    safeRecord(task, true, null, userName, workloadGroupId, queryText, path, startNanos);
                }
            }

            @Override
            public void onFailure(Exception e) {
                try {
                    listener.onFailure(e);
                } finally {
                    safeRecord(task, false, e, userName, workloadGroupId, queryText, path, startNanos);
                }
            }
        };
        chain.proceed(task, action, request, wrapped);
    }

    private void safeRecord(
        Task task,
        boolean success,
        Exception failure,
        String userName,
        String workloadGroupId,
        String queryText,
        String path,
        long startNanos
    ) {
        try {
            // Origin is REST for a PPL query; an unknown origin is treated as REST by the gate.
            if (!auditLog.isQueryCompletedAuditEnabled(userName, Origin.REST)) {
                return;
            }
            final long durationMillis = (System.nanoTime() - startNanos) / 1_000_000L;

            AuditMessage msg = new AuditMessage(AuditCategory.QUERY_COMPLETED, clusterService, Origin.REST, null);
            msg.addEffectiveUser(userName);
            msg.addRequestMethod("POST");
            if (path != null) {
                msg.addPath(path);
            }
            if (queryText != null) {
                msg.addUnescapedJsonToRequestBody(queryText);
            }
            msg.addRequestDurationMillis(durationMillis);

            if (success) {
                msg.addRequestResult("success");
                if (workloadGroupId != null) {
                    msg.addQueryWlm(workloadGroupId, null, null, null, null, null);
                }
            } else {
                msg.addRequestResult("failure");
                WorkloadGroupActionNotifier.Action wlm = wlmTracker.findSince(startNanos, workloadGroupId);
                Classification c = classify(task, failure, wlm);
                msg.addQueryFailureDetails(c.type, c.source, c.message);
                addWlm(msg, c, wlm, workloadGroupId);
                log.debug(
                    "QUERY_COMPLETED diag: topException={} causeChain=[{}] cancelReason=[{}] wlm={} -> source={} type={} signal=[{}]",
                    failure == null ? "null" : failure.getClass().getName(),
                    causeChainNames(failure),
                    cancelReason(task),
                    wlm == null ? "none" : wlm.kind(),
                    c.source,
                    c.type,
                    c.signal
                );
            }
            auditLog.logQueryCompleted(msg);
        } catch (Exception recordingError) {
            // An audit-write failure must never affect the user's response.
            log.error("Failed to write QUERY_COMPLETED audit record", recordingError);
        }
    }

    private void addWlm(AuditMessage msg, Classification c, WorkloadGroupActionNotifier.Action wlm, String headerGroupId) {
        if ("wlm".equals(c.source) && wlm != null) {
            boolean rejected = wlm.kind() == WorkloadGroupActionNotifier.Kind.REJECTED;
            String groupId = wlm.workloadGroupId() != null ? wlm.workloadGroupId() : headerGroupId;
            // The notifier carries the enforced threshold and observed usage on a rejection only; the
            // configured limit is not exposed, and a cancellation carries no resource numbers at all.
            Double threshold = rejected ? wlm.threshold() : null;
            Double usage = rejected ? wlm.observedUsage() : null;
            msg.addQueryWlm(groupId, wlm.resiliencyMode(), wlm.resourceType(), null, threshold, usage);
        } else if (headerGroupId != null) {
            msg.addQueryWlm(headerGroupId, null, null, null, null, null);
        }
    }

    /**
     * Classifies a failed PPL query into the record's {@code source}/{@code type}, following the
     * design §7.1 order. {@code signal} records which evidence set the verdict so the POC can report
     * whether classification was structural or string-derived.
     */
    private Classification classify(Task task, Exception e, WorkloadGroupActionNotifier.Action wlm) {
        final String cancelReason = cancelReason(task);
        final boolean structuralTimeout = causeChainHasName(e, QUERY_TIMEOUT_EXCEPTION);
        final boolean reasonTimeout = cancelReason != null && cancelReason.startsWith(TIMEOUT_REASON_PREFIX);

        // 1. timeout (before the generic cancel-reason check)
        if (structuralTimeout || reasonTimeout) {
            String signal = structuralTimeout
                ? "structural: cause QueryTimeoutException"
                : "string: task cancel-reason prefix \"" + TIMEOUT_REASON_PREFIX + "\"";
            String message = cancelReason != null ? cancelReason : messageOf(e);
            return new Classification("cancelled", "timeout", message, signal);
        }
        // 2. workload management (notifier fired structurally)
        if (wlm != null) {
            boolean rejected = wlm.kind() == WorkloadGroupActionNotifier.Kind.REJECTED;
            return new Classification(
                rejected ? "rejected" : "cancelled",
                "wlm",
                messageOf(e),
                "structural: WorkloadGroupActionNotifier " + wlm.kind()
            );
        }
        // 3. cancel via the task API (reason is set on our own task, and it is not a timeout)
        if (cancelReason != null) {
            return new Classification("cancelled", "cancel_api", cancelReason, "structural: CancellableTask.getReasonCancelled set");
        }
        // 4. security denial, reached structurally through the ErrorReport cause chain
        if (causeChainHas(e, OpenSearchSecurityException.class)) {
            return new Classification("denied", "security", messageOf(e), "structural: cause OpenSearchSecurityException");
        }
        // 5. cancelled, but no attributable canceller (today: search backpressure)
        if (causeChainHas(e, TaskCancelledException.class)) {
            return new Classification("cancelled", "unknown", messageOf(e), "structural: TaskCancelledException, no attributable canceller");
        }
        // 6. everything else is the engine refusing or failing the query
        return new Classification("error", "engine", messageOf(e), "structural: failure with no cancel/denial/wlm signal");
    }

    private static String cancelReason(Task task) {
        if (task instanceof CancellableTask ct && ct.isCancelled()) {
            return ct.getReasonCancelled();
        }
        return null;
    }

    private static boolean causeChainHas(Throwable t, Class<?> type) {
        Set<Throwable> seen = java.util.Collections.newSetFromMap(new IdentityHashMap<>());
        for (Throwable c = t; c != null && seen.add(c); c = c.getCause()) {
            if (type.isInstance(c)) {
                return true;
            }
        }
        return false;
    }

    private static boolean causeChainHasName(Throwable t, String className) {
        Set<Throwable> seen = java.util.Collections.newSetFromMap(new IdentityHashMap<>());
        for (Throwable c = t; c != null && seen.add(c); c = c.getCause()) {
            if (c.getClass().getName().equals(className)) {
                return true;
            }
        }
        return false;
    }

    private static String causeChainNames(Throwable t) {
        Set<Throwable> seen = java.util.Collections.newSetFromMap(new IdentityHashMap<>());
        StringBuilder sb = new StringBuilder();
        for (Throwable c = t; c != null && seen.add(c); c = c.getCause()) {
            if (sb.length() > 0) {
                sb.append(" -> ");
            }
            sb.append(c.getClass().getName());
        }
        return sb.toString();
    }

    private static String messageOf(Throwable t) {
        Set<Throwable> seen = java.util.Collections.newSetFromMap(new IdentityHashMap<>());
        String message = null;
        for (Throwable c = t; c != null && seen.add(c); c = c.getCause()) {
            if (c.getMessage() != null && !c.getMessage().isEmpty()) {
                message = c.getMessage();
            }
        }
        return message;
    }

    private static String reflectString(Object target, String method) {
        if (target == null) {
            return null;
        }
        try {
            Object o = target.getClass().getMethod(method).invoke(target);
            return o == null ? null : o.toString();
        } catch (ReflectiveOperationException | RuntimeException ignored) {
            return null;
        }
    }

    private static final class Classification {
        final String type;
        final String source;
        final String message;
        final String signal;

        Classification(String type, String source, String message, String signal) {
            this.type = type;
            this.source = source;
            this.message = message;
            this.signal = signal;
        }
    }
}
