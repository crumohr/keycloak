/*
 * Copyright 2021 Red Hat, Inc. and/or its affiliates
 * and other contributors as indicated by the @author tags.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.keycloak.operator.controllers;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.lang.reflect.Field;
import java.net.HttpURLConnection;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyManagementException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.UnrecoverableKeyException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.InvalidKeySpecException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

import jakarta.inject.Inject;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.client.Client;
import jakarta.ws.rs.client.ClientBuilder;
import jakarta.ws.rs.client.WebTarget;

import org.keycloak.OAuth2Constants;
import org.keycloak.admin.api.AdminApi;
import org.keycloak.admin.api.client.ClientApi;
import org.keycloak.admin.client.KeycloakBuilder;
import org.keycloak.admin.client.spi.ResteasyClientClassicProvider;
import org.keycloak.operator.Config;
import org.keycloak.operator.Constants;
import org.keycloak.operator.Utils;
import org.keycloak.operator.crds.v2alpha1.client.KeycloakClientSpec;
import org.keycloak.operator.crds.v2alpha1.client.KeycloakClientStatus;
import org.keycloak.operator.crds.v2alpha1.client.KeycloakClientStatusBuilder;
import org.keycloak.operator.crds.v2alpha1.client.KeycloakClientStatusCondition;
import org.keycloak.operator.crds.v2beta1.deployment.Keycloak;
import org.keycloak.operator.crds.v2beta1.deployment.KeycloakStatusAggregator;
import org.keycloak.operator.crds.v2beta1.deployment.KeycloakStatusCondition;
import org.keycloak.operator.crds.v2beta1.deployment.spec.FeatureSpec;
import org.keycloak.operator.crds.v2beta1.deployment.spec.HttpSpec;
import org.keycloak.representations.admin.v2.BaseClientRepresentation;

import io.fabric8.kubernetes.api.model.Secret;
import io.fabric8.kubernetes.api.model.apps.StatefulSet;
import io.fabric8.kubernetes.client.CustomResource;
import io.fabric8.kubernetes.client.KubernetesClient;
import io.fabric8.kubernetes.client.internal.CertUtils;
import io.javaoperatorsdk.operator.api.reconciler.Cleaner;
import io.javaoperatorsdk.operator.api.reconciler.Context;
import io.javaoperatorsdk.operator.api.reconciler.DeleteControl;
import io.javaoperatorsdk.operator.api.reconciler.ErrorStatusUpdateControl;
import io.javaoperatorsdk.operator.api.reconciler.Reconciler;
import io.javaoperatorsdk.operator.api.reconciler.UpdateControl;
import io.quarkus.logging.Log;
import org.apache.http.conn.ssl.DefaultHostnameVerifier;
import org.apache.http.conn.ssl.NoopHostnameVerifier;
import org.apache.http.conn.util.PublicSuffixMatcherLoader;

import static org.keycloak.operator.crds.v2beta1.CRDUtils.isTlsConfigured;

/**
 * Base class for Client controllers.
 *
 * @param <R> custom resource type
 * @param <T> base server type for the Client
 * @param <S> spec refined type for the Client
 */
public abstract class KeycloakClientBaseController<R extends CustomResource<? extends KeycloakClientSpec<S>, KeycloakClientStatus>, T extends BaseClientRepresentation, S extends BaseClientRepresentation>
        implements Reconciler<R>, Cleaner<R> {

    public static final String CLIENT_ADMIN_API_V2 = "client-admin-api:v2";
    private static final String HTTPS = "https";

    static class KeycloakClientStatusAggregator {
        Long generation;
        KeycloakClientStatus existingStatus;
        Map<String, KeycloakClientStatusCondition> existingConditions;
        Map<String, KeycloakClientStatusCondition> newConditions = new LinkedHashMap<String, KeycloakClientStatusCondition>();
        String uuid;
        KeycloakClientStatus.AppliedServiceAccount appliedServiceAccount;
        boolean appliedServiceAccountUpdated;

        KeycloakClientStatusAggregator(CustomResource<?, KeycloakClientStatus> resource) {
            this.generation = resource.getMetadata().getGeneration();
            this.existingStatus = Optional.ofNullable(resource.getStatus()).orElse(new KeycloakClientStatus());
            existingConditions = KeycloakStatusAggregator.getConditionMap(existingStatus.getConditions());
        }

        void setCondition(String type, Boolean status, String message) {
            KeycloakClientStatusCondition condition = new KeycloakClientStatusCondition();
            condition.setType(type);
            condition.setStatus(status);
            condition.setMessage(message);
            condition.setObservedGeneration(generation);
            newConditions.put(type, condition); // No aggregation yet
        }

        void setUuid(String uuid) {
            this.uuid = uuid;
        }

        void setAppliedServiceAccount(KeycloakClientStatus.AppliedServiceAccount appliedServiceAccount) {
            this.appliedServiceAccount = appliedServiceAccount;
            this.appliedServiceAccountUpdated = true;
        }

        // the binding is recorded or cleared exactly when a create/update succeeds, so this tells
        // the reconcile whether this run applied anything at all
        boolean hasAppliedClient() {
            return appliedServiceAccountUpdated;
        }

        KeycloakClientStatus build() {
            KeycloakClientStatusBuilder statusBuilder = new KeycloakClientStatusBuilder();
            String now = Utils.iso8601Now();
            statusBuilder.withObservedGeneration(generation);
            newConditions.values().forEach(c -> KeycloakStatusAggregator.updateConditionFromExisting(c, existingConditions, now));
            existingConditions.putAll(newConditions);
            existingConditions.computeIfAbsent(KeycloakStatusCondition.HAS_ERRORS,
                    k -> new KeycloakClientStatusCondition(KeycloakStatusCondition.HAS_ERRORS, false, null, now,
                            generation));
            statusBuilder.withConditions(new ArrayList<>(existingConditions.values().stream().sorted(Comparator.comparing(KeycloakClientStatusCondition::getType)).toList()));
            // keep the applied client identity and its ServiceAccount binding unless a create/update
            // established new ones: clearing them would lose ownership of the managed client and the
            // consent re-check of its binding on unchanged polls and error states
            statusBuilder.withUuid(uuid != null ? uuid : existingStatus.getUuid());
            statusBuilder.withAppliedServiceAccount(appliedServiceAccountUpdated ? appliedServiceAccount
                    : existingStatus.getAppliedServiceAccount());
            return statusBuilder.build();
        }

        public KeycloakClientStatus getExistingStatus() {
            return existingStatus;
        }

    }

    @Inject
    Config config;

    @Override
    public UpdateControl<R> reconcile(R resource, Context<R> context) throws Exception {
        String kcName = resource.getSpec().getKeycloakCRName();

        // TODO: this should be obtained from an informer instead
        // they can't be shared directly across controllers, so we'd have to inject the
        // KeycloakController and access via a reference to a saved context
        Keycloak keycloak = context.getClient().resources(Keycloak.class)
                .inNamespace(resource.getMetadata().getNamespace()).withName(kcName).require();

        KeycloakClientStatusAggregator statusAggregator = new KeycloakClientStatusAggregator(resource);
        KeycloakClientStatus existingStatus = statusAggregator.getExistingStatus();

        // Re-check the consent of the ServiceAccount binding recorded at apply time before any
        // desired-spec validation or conversion: the checks in prepareRepresentation are skipped
        // by a spec that is invalid or no longer federated. A definitive refusal is remembered,
        // not thrown: the desired spec may migrate the client off the refused binding, and only
        // a reconcile that does not apply such a spec rethrows it, so the error handling disables
        // the managed client. A transient Kubernetes error is thrown right away: the managed
        // client is left untouched and the reconcile retried, whatever the desired spec says.
        // A wiped status records no binding; the consent of the applied binding is then unknown
        // and no fallback infers the binding from the remote client, since that would adopt it
        // without consent. Nothing re-enables the client in that state either: a federated
        // desired spec is applied only with a granted consent, and a non-federated apply
        // replaces the client's authentication server-side, which removes the federated
        // lookup attributes.
        KeycloakClientStatus.AppliedServiceAccount appliedServiceAccount = existingStatus.getAppliedServiceAccount();
        KeycloakOIDCClientController.ServiceAccountAuthorizationException appliedBindingRefusal = null;
        if (appliedServiceAccount != null && existingStatus.getUuid() != null && existingStatus.getHash() != null) {
            try {
                verifyAppliedServiceAccount(appliedServiceAccount, context);
            } catch (KeycloakOIDCClientController.ServiceAccountUnavailableException e) {
                throw e;
            } catch (KeycloakOIDCClientController.ServiceAccountAuthorizationException e) {
                appliedBindingRefusal = e;
            }
        }

        UpdateControl<R> updateControl;
        try {
            updateControl = reconcileDesiredSpec(resource, context, keycloak, statusAggregator, existingStatus);
        } catch (Exception desiredSpecError) {
            if (appliedBindingRefusal != null) {
                // the desired spec did not migrate the client off the refused binding: the
                // withdrawal is the error that must reach the error handling and disable the
                // managed client, with the failed migration attached for the log
                appliedBindingRefusal.addSuppressed(desiredSpecError);
                throw appliedBindingRefusal;
            }
            throw desiredSpecError;
        }
        if (appliedBindingRefusal != null && !statusAggregator.hasAppliedClient()) {
            // nothing was applied, so the client is still bound to the refused ServiceAccount
            throw appliedBindingRefusal;
        }
        return updateControl;
    }

    private UpdateControl<R> reconcileDesiredSpec(R resource, Context<R> context, Keycloak keycloak,
            KeycloakClientStatusAggregator statusAggregator, KeycloakClientStatus existingStatus) throws Exception {
        if (!hasFeatureEnabled(keycloak)) {
            statusAggregator.setCondition(KeycloakClientStatusCondition.HAS_ERRORS, Boolean.TRUE, "Cannot create/update because the server does not have %s enabled".formatted(CLIENT_ADMIN_API_V2));
            KeycloakClientStatus status = statusAggregator.build();
            // the last applied hash belongs to the applied identity and binding that build() keeps:
            // without it, both the consent re-check of the recorded binding and the disable gate
            // would stay bypassed after the feature returns
            status.setHash(existingStatus.getHash());
            resource.setStatus(status);
            // nothing watches the Keycloak CR, so without a reschedule here the poll loop
            // stops and consent enforcement dies until the client CR or the operator restarts
            return UpdateControl.patchStatus(resource).rescheduleAfter(Constants.RETRY_DURATION);
        }

        S client = resource.getSpec().getClient();
        // first convert to the target representation - the spec representation is specialized
        var map = context.getClient().getKubernetesSerialization().convertValue(client, Map.class);
        map.put(BaseClientRepresentation.DISCRIMINATOR_FIELD, client.getProtocol());
        T rep = context.getClient().getKubernetesSerialization().convertValue(map, getTargetRepresentation());
        // then let the controller subclass apply specific handling
        boolean poll;
        try {
            poll = prepareRepresentation(client, rep, context);
        } catch (KeycloakOIDCClientController.ServiceAccountAuthorizationException desiredBindingRefusal) {
            recordLegacyBinding(resource, context, statusAggregator, existingStatus, client, rep);
            throw desiredBindingRefusal;
        }
        rep.setClientId(resource.getMetadata().getName());

        String hash = Utils.hash(List.of(rep));

        // A status from a build before the applied client was recorded carries the last applied
        // hash but no uuid, and an unchanged poll never applies anything that would record it:
        // such a CR was applied under the upstream semantics of owning the clientId, so the next
        // reconcile adopts the uuid of the client the realm has under it. Without the adoption the
        // CR would never act on its client again, and its cleanup would mistake it for a CR that
        // never applied anything and leave the client in place.
        final String appliedUuid;
        if (existingStatus.getUuid() != null) {
            appliedUuid = existingStatus.getUuid();
        } else if (existingStatus.getHash() != null) {
            String remoteUuid = invoke(resource, context, keycloak, clientApi -> {
                BaseClientRepresentation remote = getRemoteClient(clientApi);
                return remote == null ? null : remote.getUuid();
            });
            if (remoteUuid != null) {
                Log.warn("Client CR %s/%s: adopting the Keycloak client with clientId %s and uuid %s, which an earlier build applied without recording its identity".formatted(
                        resource.getMetadata().getNamespace(), resource.getMetadata().getName(),
                        resource.getMetadata().getName(), remoteUuid));
                statusAggregator.setUuid(remoteUuid);
            }
            appliedUuid = remoteUuid;
        } else {
            appliedUuid = null;
        }

        if (shouldUpdateClient(hash, existingStatus)) {
            // writing by clientId would silently adopt a client re-created under the same clientId,
            // so a CR with an applied client verifies the recorded identity first and sends it in
            // the body: the server rejects an update whose uuid differs from the stored client, so
            // a replacement created after the read is not modified either; a realm without the
            // client is re-created
            var response = invoke(resource, context, keycloak, clientApi -> {
                if (appliedUuid != null) {
                    BaseClientRepresentation remote = getRemoteClient(clientApi);
                    if (remote != null && !appliedUuid.equals(remote.getUuid())) {
                        throw new RuntimeException("%s, not updating it".formatted(
                                uuidConflict(resource, appliedUuid, remote.getUuid())));
                    }
                } else if (appliedServiceAccountOf(client, context) != null && getRemoteClient(clientApi) != null) {
                    // a federated client binds a consented ServiceAccount identity: an existing
                    // client under this clientId was created by someone else, and taking it over
                    // would bind that client's identity to this CR's ServiceAccount
                    throw new RuntimeException("Client CR %s/%s: a client with clientId %s already exists and was not created by this CR, not creating it".formatted(
                            resource.getMetadata().getNamespace(), resource.getMetadata().getName(),
                            resource.getMetadata().getName()));
                }
                rep.setUuid(appliedUuid);
                return clientApi.createOrUpdateClient(rep);
            });

            if (response.getStatus() == HttpURLConnection.HTTP_OK || response.getStatus() == HttpURLConnection.HTTP_CREATED) {
                BaseClientRepresentation resultingRep = response.readEntity(BaseClientRepresentation.class);
                statusAggregator.setUuid(resultingRep.getUuid());
                statusAggregator.setAppliedServiceAccount(appliedServiceAccountOf(client, context));
            } else {
                // if not ok response, throw exception to allow the retry loop
                // TODO however not all errors (something not validating) should get retried every 10 seconds
                // that should instead get captured in the status
                String message = response.hasEntity() ? response.readEntity(String.class) : "";
                throw new RuntimeException("Client update operation not sucessful with status code " + response.getStatus() + " : " + message);
            }
        } else if (existingStatus.getUuid() != null && existingStatus.getAppliedServiceAccount() == null) {
            // backfill for a client applied by an older build that recorded no binding: the
            // unchanged hash proves the applied client carries this spec's binding, so the
            // consent pre-check enforces it from the next reconcile on
            KeycloakClientStatus.AppliedServiceAccount desiredBinding = appliedServiceAccountOf(client, context);
            if (desiredBinding != null) {
                statusAggregator.setAppliedServiceAccount(desiredBinding);
            }
        }

        statusAggregator.setCondition(KeycloakClientStatusCondition.HAS_ERRORS, false, null);
        KeycloakClientStatus status = statusAggregator.build();
        status.setHash(hash);
        UpdateControl<R> updateControl;

        if (status.equals(resource.getStatus())) {
            updateControl = UpdateControl.noUpdate();
        } else {
            resource.setStatus(status);
            updateControl = UpdateControl.patchStatus(resource);
        }

        if (poll) {
            updateControl.rescheduleAfter(config.keycloak().pollIntervalSeconds(), TimeUnit.SECONDS);
        }

        return updateControl;
    }

    // A status whose client was applied by an older build records no binding, so the consent of
    // the applied binding is never re-checked and a withdrawn consent could not disable the
    // client. When the desired spec still is the applied one, its hash equals the recorded hash,
    // which proves the applied client carries this spec's binding: record it, so the error
    // handling of the very refusal enforces it instead of retrying forever.
    private void recordLegacyBinding(R resource, Context<R> context, KeycloakClientStatusAggregator statusAggregator,
            KeycloakClientStatus existingStatus, S client, T rep) {
        if (existingStatus.getUuid() == null || existingStatus.getHash() == null
                || existingStatus.getAppliedServiceAccount() != null) {
            return;
        }
        KeycloakClientStatus.AppliedServiceAccount desiredBinding = appliedServiceAccountOf(client, context);
        rep.setClientId(resource.getMetadata().getName());
        if (desiredBinding == null || !Utils.hash(List.of(rep)).equals(existingStatus.getHash())) {
            return;
        }
        statusAggregator.setAppliedServiceAccount(desiredBinding);
        // the refusal's error handling builds the status from the resource, so the backfilled
        // binding must be on it, with the hash and identity its disable gate relies on
        KeycloakClientStatus status = statusAggregator.build();
        status.setHash(existingStatus.getHash());
        resource.setStatus(status);
    }

    static boolean shouldUpdateClient(String desiredHash, KeycloakClientStatus existingStatus) {
        boolean recoveringFromServiceAccountError = existingStatus.getUuid() != null && existingStatus.getHash() != null
                && existingStatus.getConditions().stream().anyMatch(condition ->
                        KeycloakClientStatusCondition.HAS_ERRORS.equals(condition.getType()) && Boolean.TRUE.equals(condition.getStatus()));
        return !desiredHash.equals(existingStatus.getHash()) || recoveringFromServiceAccountError;
    }

    private boolean isServerReady(Context<R> context, R resource) {
        StatefulSet existingDeployment = context.getClient().resources(StatefulSet.class)
                .inNamespace(resource.getMetadata().getNamespace()).withName(resource.getSpec().getKeycloakCRName())
                .get();

        return existingDeployment != null && KeycloakRealmImportController.getReadyReplicas(existingDeployment) > 0;
    }

    // TODO: this doesn't mesh well with the current feature concept
    // we specifically need v2 enabled, so we can't simply check for client-admin-api
    // - the behavior is also version dependent later verions of keycloak presumably will have client-admin-api:v2
    //   enabled by default, so we'd need to check specifically for that feature being disabled, or remove this check altogether
    protected static boolean hasFeatureEnabled(Keycloak keycloak) {
        return Optional.ofNullable(keycloak.getSpec().getFeatureSpec()).map(FeatureSpec::getEnabledFeatures)
                .filter(ef -> ef.contains(CLIENT_ADMIN_API_V2) || (ef.size() == 1 && ef.contains("preview"))).isPresent();
    }

    abstract boolean prepareRepresentation(S crRepresentation, T targetRepresentation, Context<?> context);

    abstract Class<T> getTargetRepresentation();

    /**
     * Verifies the consent of the ServiceAccount binding recorded in the status, before any
     * desired-spec work. The reconcile remembers a definitive refusal and rethrows it unless
     * the desired spec is applied and no longer uses the refused binding; a transient failure
     * is rethrown so the managed client is left untouched and the reconcile is retried. Does
     * nothing by default: only the OIDC controller applies federated clients.
     */
    void verifyAppliedServiceAccount(KeycloakClientStatus.AppliedServiceAccount appliedServiceAccount, Context<?> context) {
    }

    /**
     * The ServiceAccount the desired spec binds the client to, or null when the desired
     * configuration is not federated; recorded in the status when an apply succeeds, and
     * cleared by an applied non-federated configuration. Returns null by default.
     */
    KeycloakClientStatus.AppliedServiceAccount appliedServiceAccountOf(S crRepresentation, Context<?> context) {
        return null;
    }

    /**
     * Whether the remote client was applied by this CR despite the status recording no identity,
     * judged from the definitive refusal of a binding: the federated subject that this CR derives
     * from the refused ServiceAccount is the only ownership proof such a status has. Only the OIDC
     * controller can tell; returns false by default.
     */
    boolean carriesDerivedSubject(BaseClientRepresentation remote, KeycloakOIDCClientController.ServiceAccountAuthorizationException refusal) {
        return false;
    }

    /**
     * Uses a finalizer to ensure clients are not orphaned unless a user goes out of
     * their way to do so
     */
    @Override
    public DeleteControl cleanup(R resource, Context<R> context) throws Exception {
        String kcName = resource.getSpec().getKeycloakCRName();

        Keycloak keycloak = context.getClient().resources(Keycloak.class)
                .inNamespace(resource.getMetadata().getNamespace()).withName(kcName).get();

        KeycloakClientStatus status = resource.getStatus();
        String appliedUuid = status == null ? null : status.getUuid();
        // a status from a build before the applied client was recorded carries the last applied
        // hash but no uuid: the CR applied a client under the upstream semantics of owning the
        // clientId, so its deletion deletes whatever the realm has under that clientId, as before
        boolean legacyAppliedClient = appliedUuid == null && status != null && status.getHash() != null;
        if (appliedUuid == null && !legacyAppliedClient) {
            // deleting by CR name would remove a Keycloak client that this CR never applied
            Log.warn("Client CR %s/%s never applied a client, nothing to delete".formatted(
                    resource.getMetadata().getNamespace(), resource.getMetadata().getName()));
            return DeleteControl.defaultDelete();
        }

        if (keycloak == null) {
            // without the Keycloak CR there is no server to reach, and keeping the finalizer
            // would block the deletion of the CR and its namespace forever: release it like
            // upstream did, at the risk of leaving the applied client in the realm
            Log.warn("Client CR %s/%s: the Keycloak CR %s is missing, the applied client may remain on the server".formatted(
                    resource.getMetadata().getNamespace(), resource.getMetadata().getName(), kcName));
            return DeleteControl.defaultDelete();
        }

        if (!hasFeatureEnabled(keycloak)) {
            // deleting now would orphan the applied client in the realm: keep the finalizer and
            // retry until the feature is enabled, so the guarded delete can run
            Log.warn("Client CR %s/%s: the applied client cannot be deleted because the server does not have %s enabled, the deletion will be retried".formatted(
                    resource.getMetadata().getNamespace(), resource.getMetadata().getName(), CLIENT_ADMIN_API_V2));
            return DeleteControl.noFinalizerRemoval().rescheduleAfter(config.keycloak().pollIntervalSeconds(), TimeUnit.SECONDS);
        }

        try {
            invoke(resource, context, keycloak, client -> {
                BaseClientRepresentation remote = getRemoteClient(client);
                if (remote == null) {
                    // already gone from the realm: nothing to delete, and the CR must not hang on its finalizer
                    return null;
                }
                if (!legacyAppliedClient && !appliedUuid.equals(remote.getUuid())) {
                    // a client re-created under the same clientId has a new uuid, so this CR no longer owns it
                    Log.warn("%s, not deleting it".formatted(uuidConflict(resource, appliedUuid, remote.getUuid())));
                    return null;
                }
                if (legacyAppliedClient) {
                    Log.warn("Client CR %s/%s: deleting the Keycloak client with clientId %s and uuid %s, which an earlier build applied without recording its identity".formatted(
                            resource.getMetadata().getNamespace(), resource.getMetadata().getName(),
                            resource.getMetadata().getName(), remote.getUuid()));
                }
                deleteRemoteClient(client);
                return null;
            });
        } catch (Exception e) {
            // the SDK retry gives up on a failing cleanup after a few attempts, which would strand
            // the CR on its finalizer with no further retry: keep the finalizer and reschedule the
            // deletion with the poll interval instead
            Log.warn("Client CR %s/%s: the Keycloak client with clientId %s could not be read or deleted (%s), the deletion will be retried".formatted(
                    resource.getMetadata().getNamespace(), resource.getMetadata().getName(),
                    resource.getMetadata().getName(), e.getMessage()));
            return DeleteControl.noFinalizerRemoval().rescheduleAfter(config.keycloak().pollIntervalSeconds(), TimeUnit.SECONDS);
        }

        return DeleteControl.defaultDelete();
    }

    // the delete has no request body to make it conditional, so the response decides: anything but
    // a success or an already-gone 404 is an error for the caller to retry
    private static void deleteRemoteClient(ClientApi clientApi) {
        var response = clientApi.deleteClient();
        try {
            int status = response.getStatus();
            if ((status >= 200 && status < 300) || status == 404) {
                // the client is gone from the realm, or was already gone: nothing to retry
                return;
            }
            throw new RuntimeException("Client delete operation not successful with status code " + status);
        } finally {
            response.close();
        }
    }

    @Override
    public ErrorStatusUpdateControl<R> updateErrorStatus(R resource, Context<R> context, Exception e) {
        Log.error("--- Error reconciling", e);

        KeycloakClientStatusAggregator status = new KeycloakClientStatusAggregator(resource);
        String message = "Error performing operations:\n" + e.getMessage();
        KeycloakClientStatus existingStatus = status.getExistingStatus();
        KeycloakOIDCClientController.ServiceAccountAuthorizationException consentRefusal =
                e instanceof KeycloakOIDCClientController.ServiceAccountAuthorizationException refusal ? refusal : null;
        // only a refusal of the binding recorded in the status disables: the applied client was
        // last applied with that ServiceAccount's consent. A refused desired binding is an
        // invalid desired spec, reported like any other, and the applied client stays as it is.
        boolean definitiveConsentLoss = consentRefusal != null
                && consentRefusal.concerns(existingStatus.getAppliedServiceAccount());
        // a status that lost the applied identity locks the CR out: nothing was recorded, so a
        // client this very CR applied before the loss is refused as someone else's, the consent
        // pre-check never runs, and a withdrawal could not disable it. The derived subject of the
        // refused binding is the only ownership proof left, so the refused remote client itself
        // is checked: fail closed for a client that carries it.
        boolean lostAppliedIdentity = consentRefusal != null && existingStatus.getUuid() == null
                && existingStatus.getAppliedServiceAccount() == null;
        if (lostAppliedIdentity || definitiveConsentLoss && existingStatus.getUuid() != null && existingStatus.getHash() != null) {
            try {
                Keycloak keycloak = context.getClient().resources(Keycloak.class)
                        .inNamespace(resource.getMetadata().getNamespace())
                        .withName(resource.getSpec().getKeycloakCRName()).get();
                if (keycloak != null && hasFeatureEnabled(keycloak)) {
                    String note = invoke(resource, context, keycloak, clientApi -> {
                        BaseClientRepresentation remote;
                        try {
                            remote = getRemoteClient(clientApi);
                        } catch (WebApplicationException readError) {
                            // the verification read failed, not the disable itself: report it
                            // separately from the patch failure handled by the caller
                            Log.warn("Client CR %s/%s: the Keycloak client with clientId %s could not be read (HTTP %d)".formatted(
                                    resource.getMetadata().getNamespace(), resource.getMetadata().getName(),
                                    resource.getMetadata().getName(), readError.getResponse().getStatus()));
                            return "Failed to read the managed client (HTTP %d), it was not disabled".formatted(
                                    readError.getResponse().getStatus());
                        }
                        if (remote == null) {
                            // already gone from the realm: nothing to disable
                            return null;
                        }
                        if (lostAppliedIdentity) {
                            // no identity was recorded, so the patch is conditional on the remote
                            // client's own uuid and only a client carrying the derived subject of
                            // the refused binding is disabled; anything else may belong to another
                            // CR and is left untouched, with the conflict reported
                            if (remote.getUuid() == null || !carriesDerivedSubject(remote, consentRefusal)) {
                                String conflictMessage = "Client CR %s/%s: the Keycloak client with clientId %s is not federated with the subject derived from the refused ServiceAccount, so this CR may not have applied it, not disabling it".formatted(
                                        resource.getMetadata().getNamespace(), resource.getMetadata().getName(),
                                        resource.getMetadata().getName());
                                Log.warn(conflictMessage);
                                return conflictMessage;
                            }
                            disableManagedClient(clientApi, remote.getUuid());
                            return "The status records no applied client: the Keycloak client with clientId %s carries the subject derived from the refused ServiceAccount, so it was disabled".formatted(
                                    resource.getMetadata().getName());
                        }
                        if (!existingStatus.getUuid().equals(remote.getUuid())) {
                            // disabling by CR name would hit a client this CR never applied;
                            // the reconcile keeps failing closed, so the conflict stays visible
                            String conflictMessage = uuidConflict(resource, existingStatus.getUuid(), remote.getUuid());
                            Log.warn("%s, not disabling it".formatted(conflictMessage));
                            return conflictMessage;
                        }
                        disableManagedClient(clientApi, existingStatus.getUuid());
                        return null;
                    });
                    if (note != null) {
                        message += "\n" + note;
                    }
                }
            } catch (Exception disableError) {
                e.addSuppressed(disableError);
                message += "\nFailed to disable the managed client: " + disableError.getMessage();
            }
        }
        // Keep the last applied identity and hash for every error: the identity lets a later consent
        // withdrawal disable the managed client, and the hash stays the last successfully applied one,
        // so a change that failed to apply still differs and is re-applied.
        status.setCondition(KeycloakClientStatusCondition.HAS_ERRORS, true, message);
        KeycloakClientStatus errorStatus = status.build();
        errorStatus.setHash(existingStatus.getHash());
        resource.setStatus(errorStatus);

        return ErrorStatusUpdateControl.patchStatus(resource).rescheduleAfter(Constants.RETRY_DURATION);
    }

    static void disableManagedClient(ClientApi clientApi, String uuid) {
        // the uuid makes the patch conditional: the server rejects it when the stored client's uuid
        // differs, so a replacement created after the verifying read is not disabled
        clientApi.patchClient(new ByteArrayInputStream(
                "{\"enabled\":false,\"uuid\":\"%s\"}".formatted(uuid).getBytes(StandardCharsets.UTF_8)));
    }

    // the client with this CR's clientId, or null when the realm no longer has one
    static BaseClientRepresentation getRemoteClient(ClientApi clientApi) {
        try {
            return clientApi.getClient();
        } catch (WebApplicationException e) {
            if (e.getResponse().getStatus() != 404) {
                throw e;
            }
            return null;
        }
    }

    static String uuidConflict(CustomResource<?, KeycloakClientStatus> resource, String appliedUuid, String remoteUuid) {
        // the operator applies and addresses the client through the CR name, so the clientId is that name
        String clientId = resource.getMetadata().getName();
        // a representation without a uuid is not the client this CR applied either
        String found = remoteUuid == null ? "no uuid" : "uuid %s".formatted(remoteUuid);
        return "Client CR %s/%s: the Keycloak client with clientId %s has %s, but this CR applied %s".formatted(
                resource.getMetadata().getNamespace(), clientId, clientId, found, appliedUuid);
    }

    @Path("admin/api")
    public interface AdminRootV2 {

        @Path("{realmName}")
        AdminApi adminApi(@PathParam("realmName") String realmName);

    }

    //TODO: for local testing only - consider removing
    private String addressOverride;

    public void setAddressOverride(String addressOverride) {
        this.addressOverride = addressOverride;
    }

    // package-private for testability: unit tests intercept the Admin API call instead of reaching a server
    <V> V invoke(R resource, Context<R> context, Keycloak keycloak,
            Function<ClientApi, V> action) {
        if (!isServerReady(context, resource)) {
            throw new RuntimeException("A replica of the server is not yet ready. The operation will be retried");
        }
        try (var kcAdmin = getAdminClient(context.getClient(), keycloak, addressOverride)) {
            var target = getWebTarget(kcAdmin);
            AdminRootV2 root = org.keycloak.admin.client.Keycloak.getClientProvider().targetProxy(target,
                    AdminRootV2.class);
            return action.apply(root.adminApi(resource.getSpec().getRealm()).clientsV2()
                    .client(resource.getMetadata().getName()));
        }
    }

    private WebTarget getWebTarget(org.keycloak.admin.client.Keycloak kcAdmin) {
        // TODO: change the api
        try {
            Field field = kcAdmin.getClass().getDeclaredField("target");
            field.setAccessible(true);
            return (WebTarget)field.get(kcAdmin);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    public static org.keycloak.admin.client.Keycloak getAdminClient(KubernetesClient client, Keycloak keycloak, String addressOverride) {
        Secret adminSecret = client.resources(Secret.class)
                .inNamespace(keycloak.getMetadata().getNamespace())
                .withName(keycloak.getMetadata().getName() + "-admin").require();

        String adminUrl = getAdminUrl(keycloak, client, addressOverride);

        Client restEasyClient = null;

        // create a custom client if using https/mtls
        if (adminUrl.startsWith(HTTPS)) {
            String serviceHostname = URI.create(adminUrl).getHost();
            restEasyClient = createRestEasyClient(client, keycloak, serviceHostname, restEasyClient);
        }

        return KeycloakBuilder.builder()
                .serverUrl(adminUrl)
                .realm("master") // TODO: could be configured differently
                // TODO: validate these fields
                .clientId(new String(Base64.getDecoder().decode(adminSecret.getData().get(Constants.CLIENT_ID_KEY)),
                        StandardCharsets.UTF_8))
                .clientSecret(new String(Base64.getDecoder().decode(adminSecret.getData().get(Constants.CLIENT_SECRET_KEY)),
                                StandardCharsets.UTF_8))
                .grantType(OAuth2Constants.CLIENT_CREDENTIALS)
                .resteasyClient(restEasyClient)
                .build();
    }

    private static Client createRestEasyClient(KubernetesClient client, Keycloak keycloak, String serviceHostname, Client restEasyClient) {
        // add server cert trust
        String tlsSecretName = keycloak.getSpec().getHttpSpec().getTlsSecret();
        Secret tlsSecret = client.resources(Secret.class)
                .inNamespace(keycloak.getMetadata().getNamespace()).withName(tlsSecretName).require();
        byte[] certBytes = Base64.getDecoder().decode(tlsSecret.getData().get("tls.crt"));

        try {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(certBytes));
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
            ks.load(null);
            ks.setCertificateEntry("cert", cert);
            tmf.init(ks);
            SSLContext sslContext = SSLContext.getInstance("TLS");
            KeyManager[] keyManagers = createKeyManagers(client, keycloak);

            sslContext.init(keyManagers, tmf.getTrustManagers(), null);

            ClientBuilder clientBuilder = ResteasyClientClassicProvider.createClientBuilder().sslContext(sslContext);

            // Only disable hostname verification when the cert does not cover the service hostname
            // (TLS passthrough case where the cert carries an external name) and it's a leaf cert
            if (disableHostnameVerification(serviceHostname, tlsSecretName, cert)) {
                clientBuilder.hostnameVerifier(NoopHostnameVerifier.INSTANCE);
            }

            restEasyClient = clientBuilder.build();
        } catch (CertificateException | NoSuchAlgorithmException | KeyStoreException | IOException
                | KeyManagementException | UnrecoverableKeyException | InvalidKeySpecException e) {
            throw new RuntimeException(e);
        }
        return restEasyClient;
    }

    static boolean disableHostnameVerification(String serviceHostname, String tlsSecretName, X509Certificate cert) {
        if (!certCoversHostname(cert, serviceHostname)) {
            if (cert.getBasicConstraints() < 0) {
                Log.debugf("Server certificate in secret '%s' does not cover service hostname '%s'; disabling hostname verification", tlsSecretName, serviceHostname);
                return true;
            }
            throw new RuntimeException("Cannot safely connect to the admin TLS via the service hostname. The server TLS certificate in secret '" + tlsSecretName
                    + "' does not match the service hostname yet it is a CA certificate, not a leaf (end-entity) certificate.");
        }
        return false;
    }

    private static KeyManager[] createKeyManagers(KubernetesClient client, Keycloak keycloak)
            throws UnrecoverableKeyException, KeyStoreException, NoSuchAlgorithmException, CertificateException,
            InvalidKeySpecException, IOException {
        if (keycloak.getSpec().getAdminSpec() == null) {
            return null;
        }
        String clientTlsSecretName = keycloak.getSpec().getAdminSpec().getTlsSecret();
        if (clientTlsSecretName == null) {
            return null;
        }
        Secret clientTlsSecret = client.resources(Secret.class)
                .inNamespace(keycloak.getMetadata().getNamespace()).withName(clientTlsSecretName).require();

        byte[] certBytes = Base64.getDecoder().decode(clientTlsSecret.getData().get("tls.crt"));
        byte[] keyBytes = Base64.getDecoder().decode(clientTlsSecret.getData().get("tls.key"));

        KeyStore store = null;
        // TODO: key type algorithm type could be specifiable in the CR, inferred in a better way (not sure where the quarkus logic is for this), or
        // in some cases specified in the files - BEGIN RSA PRIVATE KEY
        try {
            store = CertUtils.createKeyStore(new ByteArrayInputStream(certBytes), new ByteArrayInputStream(keyBytes), "RSA", null, null, null);
        } catch (Exception e) {
            store = CertUtils.createKeyStore(new ByteArrayInputStream(certBytes), new ByteArrayInputStream(keyBytes), "EC", null, null, null);
        }

        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(store, null);
        return kmf.getKeyManagers();
    }

    static boolean certCoversHostname(X509Certificate cert, String hostname) {
        try {
            new DefaultHostnameVerifier(PublicSuffixMatcherLoader.getDefault()).verify(hostname, cert);
            return true;
        } catch (javax.net.ssl.SSLException e) {
            return false;
        }
    }

    private static String getAdminUrl(Keycloak keycloak, KubernetesClient client, String addressOverride) {
        boolean https = isTlsConfigured(keycloak);
        String protocol = https?HTTPS:"http";
        String address = addressOverride;

        int port = https?HttpSpec.serviceHttpsPort(keycloak):HttpSpec.serviceHttpPort(keycloak);

        if (address == null) {
            // uses the service host - TODO: assumes the operator and the keycloak instance are in the same cluster
            // this may not eventually hold if we are flexible about where the kube client can target
            address = String.format("%s.%s.svc:%s", KeycloakServiceDependentResource.getServiceName(keycloak),
                    keycloak.getMetadata().getNamespace(), port);
        }

        var relativePath = KeycloakDeploymentDependentResource.readConfigurationValue(Constants.KEYCLOAK_HTTP_RELATIVE_PATH_KEY, keycloak, client)
                .map(path -> !path.isEmpty() && !path.startsWith("/") ? "/" + path : path)
                .orElse("");

        return String.format("%s://%s%s", protocol, address, relativePath);
    }

}
