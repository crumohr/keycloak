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

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;

import org.keycloak.operator.Constants;
import org.keycloak.operator.crds.v2alpha1.client.KeycloakClientStatus;
import org.keycloak.operator.crds.v2alpha1.client.KeycloakOIDCClient;
import org.keycloak.operator.crds.v2alpha1.client.KeycloakOIDCClientRepresentation;
import org.keycloak.operator.crds.v2alpha1.client.KeycloakOIDCClientRepresentation.ServiceAccountRef;
import org.keycloak.representations.admin.v2.BaseClientRepresentation;
import org.keycloak.representations.admin.v2.OIDCClientRepresentation;
import org.keycloak.representations.admin.v2.OIDCClientRepresentation.Auth;

import io.fabric8.kubernetes.api.model.HasMetadata;
import io.fabric8.kubernetes.api.model.Secret;
import io.fabric8.kubernetes.api.model.SecretKeySelector;
import io.fabric8.kubernetes.api.model.ServiceAccount;
import io.fabric8.kubernetes.client.KubernetesClientException;
import io.fabric8.kubernetes.client.ResourceNotFoundException;
import io.javaoperatorsdk.operator.api.reconciler.Context;
import io.javaoperatorsdk.operator.api.reconciler.ControllerConfiguration;

// No controller RBAC for ServiceAccounts: reads are granted per namespace by binding
// the keycloak-operator-serviceaccount-reader ClusterRole, so the consent check fails
// closed wherever the namespace owner has not bound it.
@ControllerConfiguration
public class KeycloakOIDCClientController extends KeycloakClientBaseController<KeycloakOIDCClient, OIDCClientRepresentation, KeycloakOIDCClientRepresentation> {

    // Source of truth: FederatedJWTClientAuthenticator.PROVIDER_ID in keycloak-services.
    static final String FEDERATED_JWT_METHOD = "federated-jwt";

    static class ServiceAccountException extends RuntimeException {
        ServiceAccountException(String message) {
            super(message);
        }
    }

    // The ServiceAccount read gave a definitive answer: this client is not allowed to use it.
    // The refused ServiceAccount travels with the refusal: only the refusal of the binding
    // recorded in the status revokes the consent the client was applied with, while a refused
    // desired binding is an invalid desired spec and leaves the applied client alone.
    static class ServiceAccountAuthorizationException extends ServiceAccountException {
        private final String namespace;
        private final String name;

        ServiceAccountAuthorizationException(String namespace, String name, String message) {
            super(message);
            this.namespace = namespace;
            this.name = name;
        }

        // true when this refusal concerns the binding recorded in the status
        boolean concerns(KeycloakClientStatus.AppliedServiceAccount appliedServiceAccount) {
            return appliedServiceAccount != null
                    && appliedServiceAccount.getNamespace().equals(namespace)
                    && appliedServiceAccount.getName().equals(name);
        }

        // the subject a client CR derives from the refused binding
        String derivedSubject() {
            return serviceAccountSubject(namespace, name);
        }
    }

    // The consent could not be checked (e.g. API server unreachable): leave the managed client untouched and retry.
    static class ServiceAccountUnavailableException extends ServiceAccountException {
        ServiceAccountUnavailableException(String message, Throwable cause) {
            super(message);
            initCause(cause);
        }
    }

    @Override
    Class<OIDCClientRepresentation> getTargetRepresentation() {
        return OIDCClientRepresentation.class;
    }

    @Override
    boolean prepareRepresentation(
            KeycloakOIDCClientRepresentation crRepresentation, OIDCClientRepresentation targetRepresentation,
            Context<?> context) {
        boolean poll = false;
        // create the payload via inlining of the secret
        Auth auth = crRepresentation.getAuth();
        if (auth != null) {
            Auth targetAuth = targetRepresentation.getAuth();
            var additionalFields = targetAuth.getAdditionalFields();
            SecretKeySelector secretSelector = context.getClient().getKubernetesSerialization()
                    .convertValue(additionalFields.get("secretRef"), SecretKeySelector.class);
            ServiceAccountRef serviceAccountRef = context.getClient().getKubernetesSerialization()
                    .convertValue(additionalFields.get("serviceAccountRef"), ServiceAccountRef.class);
            boolean federatedJwt = FEDERATED_JWT_METHOD.equals(auth.getMethod());

            // Reject secret material before resolving secretRef so federated auth never reads Secrets.
            if (federatedJwt && (secretSelector != null || auth.getSecret() != null)) {
                throw new IllegalArgumentException("secretRef and secret cannot be used with federated-jwt authentication");
            }
            if (federatedJwt && serviceAccountRef == null) {
                throw new IllegalArgumentException("serviceAccountRef is required with federated-jwt authentication");
            }
            if (federatedJwt && (auth.getIdentityProvider() == null || auth.getIdentityProvider().isBlank())) {
                throw new IllegalArgumentException("identityProvider is required with federated-jwt authentication");
            }
            if (!federatedJwt && serviceAccountRef != null) {
                throw new IllegalArgumentException("serviceAccountRef can only be used with federated-jwt authentication");
            }

            additionalFields.remove("secretRef");
            additionalFields.remove("serviceAccountRef");
            if (secretSelector != null) {
                poll = true;

                boolean optional = Boolean.TRUE.equals(secretSelector.getOptional());

                String namespace = context.getPrimaryResource().getMetadata().getNamespace();
                Secret secret = context.getClient().resources(Secret.class)
                        .inNamespace(namespace).withName(secretSelector.getName()).get();

                String kind = HasMetadata.getKind(KeycloakOIDCClient.class);
                
                if (secret == null || !kind.equals(secret.getMetadata().getLabels().get(Constants.KEYCLOAK_KIND_ANNOTATION))) {
                    if (!optional) {
                        throw new ResourceNotFoundException(String.format("Secret %s/%s not found with %s=%s label", namespace, secretSelector.getName(), Constants.KEYCLOAK_KIND_ANNOTATION, kind));
                    }
                } else {
                    String value = secret.getData().get(secretSelector.getKey());

                    if (value == null) {
                        if (!optional) {
                            throw new ResourceNotFoundException(String.format("Secret key %s in %s/%s not found", secretSelector.getKey(), namespace, secretSelector.getName()));
                        }
                    } else {
                        targetRepresentation.getAuth().setSecret(new String(Base64.getDecoder().decode(value), StandardCharsets.UTF_8));
                    }
                }
            }

            if (federatedJwt) {
                poll = true;
                String namespace = serviceAccountNamespace(serviceAccountRef, context.getPrimaryResource().getMetadata().getNamespace());
                // the subject is derived from the spec alone, before the consent read: a refusal
                // leaves a complete representation behind for the caller to hash
                targetAuth.setSubject(serviceAccountSubject(namespace, serviceAccountRef.getName()));
                checkServiceAccountConsent(namespace, serviceAccountRef.getName(), context);
            } else {
                // The CRD hides subject; discard any value supplied through raw additional fields on other methods.
                targetAuth.setSubject(null);
            }
        }
        return poll;
    }

    @Override
    void verifyAppliedServiceAccount(KeycloakClientStatus.AppliedServiceAccount appliedServiceAccount, Context<?> context) {
        checkServiceAccountConsent(appliedServiceAccount.getNamespace(), appliedServiceAccount.getName(), context);
    }

    @Override
    KeycloakClientStatus.AppliedServiceAccount appliedServiceAccountOf(KeycloakOIDCClientRepresentation crRepresentation, Context<?> context) {
        Auth auth = crRepresentation.getAuth();
        if (auth == null || !FEDERATED_JWT_METHOD.equals(auth.getMethod())) {
            return null;
        }
        // the reference reaches a deserialized CR as an additional field, while the CRD-facing type
        // carries it as a typed property: converting through a map, like the base controller does
        // for the whole client, yields the same value for both shapes
        var authMap = context.getClient().getKubernetesSerialization().convertValue(auth, Map.class);
        ServiceAccountRef serviceAccountRef = context.getClient().getKubernetesSerialization()
                .convertValue(authMap.get("serviceAccountRef"), ServiceAccountRef.class);
        if (serviceAccountRef == null) {
            return null;
        }
        KeycloakClientStatus.AppliedServiceAccount appliedServiceAccount = new KeycloakClientStatus.AppliedServiceAccount();
        appliedServiceAccount.setNamespace(serviceAccountNamespace(serviceAccountRef, context.getPrimaryResource().getMetadata().getNamespace()));
        appliedServiceAccount.setName(serviceAccountRef.getName());
        return appliedServiceAccount;
    }

    // the assertion subject the server matches the client by: derived from the ServiceAccount
    // the client CR binds the client to
    static String serviceAccountSubject(String namespace, String name) {
        return "system:serviceaccount:%s:%s".formatted(namespace, name);
    }

    @Override
    boolean carriesDerivedSubject(BaseClientRepresentation remote, ServiceAccountAuthorizationException refusal) {
        // a federated client is identified by its subject: a remote client carrying the subject
        // this CR derives from the refused binding was applied by this CR, and a client of another
        // method or subject was not
        if (!(remote instanceof OIDCClientRepresentation oidc) || oidc.getAuth() == null) {
            return false;
        }
        return FEDERATED_JWT_METHOD.equals(oidc.getAuth().getMethod())
                && refusal.derivedSubject().equals(oidc.getAuth().getSubject());
    }

    static String serviceAccountNamespace(ServiceAccountRef serviceAccountRef, String clientNamespace) {
        return serviceAccountRef.getNamespace() == null || serviceAccountRef.getNamespace().isBlank()
                ? clientNamespace : serviceAccountRef.getNamespace();
    }

    // Reads the ServiceAccount and fails closed unless it exists and consents to this client CR.
    // Used for the desired spec and for the binding recorded in the status, so a withdrawn consent
    // disables the managed client in both paths.
    private void checkServiceAccountConsent(String namespace, String name, Context<?> context) {
        ServiceAccount serviceAccount;
        try {
            serviceAccount = context.getClient().resources(ServiceAccount.class)
                    .inNamespace(namespace).withName(name).get();
        } catch (KubernetesClientException e) {
            if (e.getCode() == 403) {
                throw new ServiceAccountAuthorizationException(namespace, name, "RBAC denied get on ServiceAccount %s/%s".formatted(namespace, name));
            }
            throw new ServiceAccountUnavailableException("Consent for ServiceAccount %s/%s could not be checked: %s".formatted(namespace, name, e.getMessage()), e);
        }
        if (serviceAccount == null || serviceAccount.getMetadata().getDeletionTimestamp() != null) {
            throw new ServiceAccountAuthorizationException(namespace, name, "ServiceAccount %s/%s not found".formatted(namespace, name));
        }
        String consent = serviceAccount.getMetadata().getAnnotations() == null ? null
                : serviceAccount.getMetadata().getAnnotations().get(Constants.ALLOWED_OIDC_CLIENT_ANNOTATION);
        String allowedClient = allowedClient(context);
        boolean consented = consent != null && Arrays.stream(consent.split(","))
                .map(String::trim).anyMatch(allowedClient::equals);
        if (!consented) {
            throw new ServiceAccountAuthorizationException(namespace, name,
                    "ServiceAccount %s/%s does not consent to client %s: the consent value must name the client as <namespace>/<name>@<realm>"
                            .formatted(namespace, name, allowedClient));
        }
    }

    // Consent names the realm as well: a value written ahead of time cannot be claimed by a
    // client CR that points the same namespace and name at another realm.
    static String allowedClient(Context<?> context) {
        KeycloakOIDCClient client = (KeycloakOIDCClient) context.getPrimaryResource();
        return "%s/%s@%s".formatted(client.getMetadata().getNamespace(), client.getMetadata().getName(),
                client.getSpec().getRealm());
    }

}
