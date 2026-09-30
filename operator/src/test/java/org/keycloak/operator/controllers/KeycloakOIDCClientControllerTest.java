package org.keycloak.operator.controllers;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

import org.keycloak.operator.Constants;
import org.keycloak.operator.crds.v2alpha1.client.KeycloakOIDCClient;
import org.keycloak.operator.crds.v2alpha1.client.KeycloakOIDCClientRepresentation;
import org.keycloak.operator.crds.v2alpha1.client.KeycloakOIDCClientRepresentation.AuthWithSecretRef;
import org.keycloak.operator.crds.v2alpha1.client.KeycloakOIDCClientSpec;
import org.keycloak.representations.admin.v2.OIDCClientRepresentation;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.fabric8.kubernetes.api.model.HasMetadata;
import io.fabric8.kubernetes.api.model.KubernetesResourceList;
import io.fabric8.kubernetes.api.model.ObjectMeta;
import io.fabric8.kubernetes.api.model.Secret;
import io.fabric8.kubernetes.api.model.ServiceAccount;
import io.fabric8.kubernetes.client.KubernetesClient;
import io.fabric8.kubernetes.client.KubernetesClientException;
import io.fabric8.kubernetes.client.dsl.MixedOperation;
import io.fabric8.kubernetes.client.dsl.NonNamespaceOperation;
import io.fabric8.kubernetes.client.dsl.Resource;
import io.fabric8.kubernetes.client.utils.KubernetesSerialization;
import io.javaoperatorsdk.operator.api.reconciler.Context;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class KeycloakOIDCClientControllerTest {

    private final KeycloakOIDCClientController controller = new KeycloakOIDCClientController();
    private final Context<KeycloakOIDCClient> context = mock(Context.class);
    private final KubernetesClient client = mock(KubernetesClient.class);
    private final ObjectMapper mapper = new ObjectMapper();

    @BeforeEach
    void setUp() {
        when(context.getClient()).thenReturn(client);
        when(client.getKubernetesSerialization()).thenReturn(new KubernetesSerialization(mapper, true));
        KeycloakOIDCClient resource = new KeycloakOIDCClient();
        resource.setMetadata(new ObjectMeta());
        resource.getMetadata().setNamespace("applications");
        resource.getMetadata().setName("oidc-client");
        KeycloakOIDCClientSpec spec = new KeycloakOIDCClientSpec();
        spec.setRealm("realm");
        resource.setSpec(spec);
        when(context.getPrimaryResource()).thenReturn(resource);
    }

    // Deep stubs return null for the parameterized fabric8 DSL, so each level is stubbed explicitly.
    @SuppressWarnings("unchecked")
    private <T extends HasMetadata> Resource<T> stubbedResource(Class<T> type, String namespace, String name) {
        MixedOperation<T, KubernetesResourceList<T>, Resource<T>> resources = mock(MixedOperation.class);
        NonNamespaceOperation<T, KubernetesResourceList<T>, Resource<T>> namespaced = mock(NonNamespaceOperation.class);
        Resource<T> resource = mock(Resource.class);
        when(client.resources(type)).thenReturn(resources);
        when(resources.inNamespace(namespace)).thenReturn(namespaced);
        when(namespaced.withName(name)).thenReturn(resource);
        return resource;
    }

    private RepresentationPair federatedRepresentation(Map<String, Object> fields) {
        return representations("federated-jwt", fields, "kubernetes");
    }

    private record RepresentationPair(KeycloakOIDCClientRepresentation cr, OIDCClientRepresentation target) {
    }

    private RepresentationPair representations(String method, Map<String, Object> fields, String identityProvider) {
        AuthWithSecretRef crAuth = new AuthWithSecretRef();
        crAuth.setMethod(method);
        crAuth.setIdentityProvider(identityProvider);
        crAuth.setAdditionalFields(new HashMap<>(fields));
        KeycloakOIDCClientRepresentation cr = new KeycloakOIDCClientRepresentation();
        cr.setAuth(crAuth);

        OIDCClientRepresentation.Auth targetAuth = new OIDCClientRepresentation.Auth();
        targetAuth.setMethod(method);
        targetAuth.setAdditionalFields(new HashMap<>(fields));
        OIDCClientRepresentation target = new OIDCClientRepresentation();
        target.setAuth(targetAuth);
        return new RepresentationPair(cr, target);
    }

    private static ServiceAccount consentedServiceAccount() {
        ServiceAccount serviceAccount = new ServiceAccount();
        serviceAccount.setMetadata(new ObjectMeta());
        serviceAccount.getMetadata().setAnnotations(Map.of(Constants.ALLOWED_OIDC_CLIENT_ANNOTATION, "applications/oidc-client@realm"));
        return serviceAccount;
    }

    // the subject is derived from the spec alone, before the consent read: any smuggled value is
    // overwritten, and the reference never reaches the server
    @ParameterizedTest(name = "{0}")
    @MethodSource
    void derivesTheSubjectFromTheServiceAccountReference(String name, Map<String, Object> fields,
            String serviceAccountNamespace, String expectedSubject) {
        var pair = federatedRepresentation(fields);
        when(stubbedResource(ServiceAccount.class, serviceAccountNamespace, "workload").get())
                .thenReturn(consentedServiceAccount());

        assertTrue(controller.prepareRepresentation(pair.cr(), pair.target(), context));

        assertEquals(expectedSubject, pair.target().getAuth().getSubject());
        assertFalse(pair.target().getAuth().getAdditionalFields().containsKey("serviceAccountRef"));
    }

    static List<Arguments> derivesTheSubjectFromTheServiceAccountReference() {
        return List.of(
                Arguments.of("the reference namespace defaults to the client CR namespace",
                        Map.of("serviceAccountRef", Map.of("name", "workload")),
                        "applications", "system:serviceaccount:applications:workload"),
                Arguments.of("the explicit cross-namespace reference",
                        Map.of("serviceAccountRef", Map.of("namespace", "orders", "name", "workload")),
                        "orders", "system:serviceaccount:orders:workload"),
                Arguments.of("a subject smuggled in as an additional field is overwritten",
                        Map.of("serviceAccountRef", Map.of("name", "workload"),
                                "subject", "system:serviceaccount:other-namespace:privileged"),
                        "applications", "system:serviceaccount:applications:workload"));
    }

    // Consent values must name the client as an exact "namespace/name@realm" entry of a
    // comma-separated list: anything else fails closed, so a consent written ahead of time cannot
    // be claimed by a client CR that points the same name at another realm.
    @ParameterizedTest(name = "consent \"{0}\" grants: {1}")
    @MethodSource
    void grantsConsentOnlyForTheExactNamespaceNameAndRealm(String consentValue, boolean granted, String messagePart) {
        var pair = federatedRepresentation(Map.of("serviceAccountRef", Map.of("name", "workload")));
        ServiceAccount serviceAccount = new ServiceAccount();
        serviceAccount.setMetadata(new ObjectMeta());
        if (consentValue != null) {
            serviceAccount.getMetadata().setAnnotations(Map.of(Constants.ALLOWED_OIDC_CLIENT_ANNOTATION, consentValue));
        }
        when(stubbedResource(ServiceAccount.class, "applications", "workload").get()).thenReturn(serviceAccount);

        if (granted) {
            assertTrue(controller.prepareRepresentation(pair.cr(), pair.target(), context));
            assertEquals("system:serviceaccount:applications:workload", pair.target().getAuth().getSubject());
        } else {
            var error = assertThrows(KeycloakOIDCClientController.ServiceAccountAuthorizationException.class,
                    () -> controller.prepareRepresentation(pair.cr(), pair.target(), context));
            assertTrue(error.getMessage().contains(messagePart));
        }
    }

    static List<Arguments> grantsConsentOnlyForTheExactNamespaceNameAndRealm() {
        return List.of(
                // the only value besides the exact name that grants: surrounding whitespace is trimmed
                Arguments.of(" applications/oidc-client@realm ", true, ""),
                Arguments.of("Applications/OIDC-Client@realm", false, "does not consent"),
                Arguments.of("applications/oidc-client@realm/", false, "does not consent"),
                Arguments.of("/applications/oidc-client@realm", false, "does not consent"),
                Arguments.of("oidc-client@realm", false, "does not consent"),
                Arguments.of("", false, "does not consent"),
                Arguments.of("applications/oidc-client@realm;applications/other@realm", false, "does not consent"),
                Arguments.of("applications/oidc-client@other-realm", false, "applications/oidc-client@realm"),
                Arguments.of("applications/oidc-client@", false, "does not consent"),
                Arguments.of(null, false, "does not consent"),
                Arguments.of("applications/other@realm", false, "does not consent"),
                Arguments.of("applications/oidc-client", false, "must name the client as <namespace>/<name>@<realm>"),
                Arguments.of("other/ns@realm, applications/oidc-client@other-realm, applications/oidc-client@realm ", true, ""));
    }

    // The consent check fails closed: a missing, deleted or unreadable ServiceAccount never
    // prepares the representation.
    @ParameterizedTest(name = "{0}")
    @MethodSource
    void failsClosedWhenTheServiceAccountIsMissingDeletedOrUnreadable(String name,
            Consumer<Resource<ServiceAccount>> stubbing, Class<? extends Exception> expected, String messagePart) {
        var pair = federatedRepresentation(Map.of("serviceAccountRef", Map.of("name", "workload")));
        stubbing.accept(stubbedResource(ServiceAccount.class, "applications", "workload"));

        var error = assertThrows(expected, () -> controller.prepareRepresentation(pair.cr(), pair.target(), context));

        assertTrue(error.getMessage().contains(messagePart));
    }

    static List<Arguments> failsClosedWhenTheServiceAccountIsMissingDeletedOrUnreadable() {
        ServiceAccount deleting = consentedServiceAccount();
        deleting.getMetadata().setDeletionTimestamp("2026-09-28T00:00:00Z");
        return List.of(
                Arguments.of("the ServiceAccount is missing", (Consumer<Resource<ServiceAccount>>) resource ->
                        when(resource.get()).thenReturn(null),
                        KeycloakOIDCClientController.ServiceAccountAuthorizationException.class, "not found"),
                Arguments.of("the ServiceAccount is being deleted", (Consumer<Resource<ServiceAccount>>) resource ->
                        when(resource.get()).thenReturn(deleting),
                        KeycloakOIDCClientController.ServiceAccountAuthorizationException.class, "not found"),
                // a denied read is an RBAC error: the check fails closed wherever the namespace
                // owner has not bound the reader ClusterRole
                Arguments.of("the read is RBAC-denied", (Consumer<Resource<ServiceAccount>>) resource ->
                        when(resource.get()).thenThrow(new KubernetesClientException("forbidden", 403, null)),
                        KeycloakOIDCClientController.ServiceAccountAuthorizationException.class, "RBAC denied"),
                // the consent could not be checked: leave the managed client untouched and retry
                Arguments.of("the read fails transiently", (Consumer<Resource<ServiceAccount>>) resource ->
                        when(resource.get()).thenThrow(new KubernetesClientException("api server unavailable", 500, null)),
                        KeycloakOIDCClientController.ServiceAccountUnavailableException.class, "could not be checked"));
    }

    // The controller repeats the CRD validation so an unvalidated CR from a source that bypassed
    // admission, for example a restored backup, still fails closed.
    @ParameterizedTest(name = "{0}")
    @MethodSource
    void rejectsInvalidAuthenticationCombinations(String name, String method, Map<String, Object> fields,
            String identityProvider, String messagePart, Class<? extends HasMetadata> neverRead) {
        var pair = representations(method, fields, identityProvider);

        var error = assertThrows(IllegalArgumentException.class,
                () -> controller.prepareRepresentation(pair.cr(), pair.target(), context));

        assertTrue(error.getMessage().contains(messagePart));
        assertNull(pair.target().getAuth().getSubject());
        if (neverRead != null) {
            verify(client, never()).resources(neverRead);
        }
    }

    static List<Arguments> rejectsInvalidAuthenticationCombinations() {
        return List.of(
                // secret material is rejected before the Secret is read, so federated auth never
                // reads Secrets
                Arguments.of("federated-jwt with a secretRef", "federated-jwt",
                        Map.of("serviceAccountRef", Map.of("name", "workload"),
                                "secretRef", Map.of("name", "credentials", "key", "secret")),
                        "kubernetes", "secretRef and secret cannot be used with federated-jwt authentication", Secret.class),
                Arguments.of("federated-jwt without a serviceAccountRef", "federated-jwt", Map.of(),
                        "kubernetes", "serviceAccountRef is required with federated-jwt authentication", null),
                // a missing identity provider is not repeated by the CRD rule, so the controller
                // must reject it before the ServiceAccount is read
                Arguments.of("federated-jwt without an identityProvider", "federated-jwt",
                        Map.of("serviceAccountRef", Map.of("name", "workload")),
                        null, "identityProvider is required with federated-jwt authentication", ServiceAccount.class),
                Arguments.of("a serviceAccountRef with another method", "client-secret",
                        Map.of("serviceAccountRef", Map.of("name", "workload")),
                        null, "serviceAccountRef can only be used with federated-jwt authentication", null));
    }

    @Test
    void switchingToClientSecretResolvesSecretAndDropsFederatedFields() {
        var pair = representations("client-secret", Map.of("secretRef", Map.of("name", "credentials", "key", "secret")), null);
        Secret secret = new Secret();
        secret.setMetadata(new ObjectMeta());
        secret.getMetadata().setLabels(Map.of(Constants.KEYCLOAK_KIND_ANNOTATION, "KeycloakOIDCClient"));
        secret.setData(Map.of("secret", Base64.getEncoder().encodeToString("secret-value".getBytes(StandardCharsets.UTF_8))));
        when(stubbedResource(Secret.class, "applications", "credentials").get()).thenReturn(secret);

        // secretRef changes must be picked up on the poll interval, so preparation requests a reschedule
        assertTrue(controller.prepareRepresentation(pair.cr(), pair.target(), context));

        assertEquals("secret-value", pair.target().getAuth().getSecret());
        // the CRD hides subject: a method switch is valid only after the federated reference is
        // gone from the CR, and any leftover value must not reach the server
        assertNull(pair.target().getAuth().getSubject());
        assertFalse(pair.target().getAuth().getAdditionalFields().containsKey("secretRef"));
    }
}
