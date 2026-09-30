package org.keycloak.operator.controllers;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.stream.Stream;

import jakarta.ws.rs.InternalServerErrorException;
import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.core.Response;

import org.keycloak.admin.api.client.ClientApi;
import org.keycloak.operator.Config;
import org.keycloak.operator.Constants;
import org.keycloak.operator.crds.v2alpha1.client.KeycloakClientStatus;
import org.keycloak.operator.crds.v2alpha1.client.KeycloakClientStatusCondition;
import org.keycloak.operator.crds.v2alpha1.client.KeycloakOIDCClient;
import org.keycloak.operator.crds.v2alpha1.client.KeycloakOIDCClientBuilder;
import org.keycloak.operator.crds.v2alpha1.client.KeycloakOIDCClientRepresentation;
import org.keycloak.operator.crds.v2alpha1.client.KeycloakOIDCClientSpec;
import org.keycloak.operator.crds.v2beta1.deployment.Keycloak;
import org.keycloak.operator.crds.v2beta1.deployment.KeycloakSpec;
import org.keycloak.operator.crds.v2beta1.deployment.spec.FeatureSpec;
import org.keycloak.representations.admin.v2.BaseClientRepresentation;
import org.keycloak.representations.admin.v2.OIDCClientRepresentation;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.fabric8.kubernetes.api.model.HasMetadata;
import io.fabric8.kubernetes.api.model.KubernetesResourceList;
import io.fabric8.kubernetes.api.model.ObjectMeta;
import io.fabric8.kubernetes.api.model.Secret;
import io.fabric8.kubernetes.api.model.SecretKeySelector;
import io.fabric8.kubernetes.api.model.ServiceAccount;
import io.fabric8.kubernetes.client.KubernetesClient;
import io.fabric8.kubernetes.client.KubernetesClientException;
import io.fabric8.kubernetes.client.dsl.MixedOperation;
import io.fabric8.kubernetes.client.dsl.NonNamespaceOperation;
import io.fabric8.kubernetes.client.dsl.Resource;
import io.fabric8.kubernetes.client.utils.KubernetesSerialization;
import io.javaoperatorsdk.operator.api.reconciler.Context;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.mockito.ArgumentCaptor;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

public class KeycloakClientBaseControllerTest {

    private static final String MANAGED_UUID = "managed-uuid";
    private static final String REPLACEMENT_UUID = "replacement-uuid";
    private static final String LAST_APPLIED_HASH = "last-applied-hash";

    /**
     * A self-signed end-entity (leaf) certificate with basicConstraints CA:FALSE.
     * Generated with: openssl req -x509 -newkey rsa:2048 -days 3650 -nodes
     *   -subj "/CN=leaf" -addext "basicConstraints=critical,CA:FALSE" -addext "keyUsage=digitalSignature"
     */
    private static final String LEAF_CERT_BASE64 =
            "MIIC6DCCAdCgAwIBAgIUJWec0PsSAPd04DjksQhHR8K6n4gwDQYJKoZIhvcNAQEL" +
            "BQAwDzENMAsGA1UEAwwEbGVhZjAeFw0yNjA5MjExNjIyMDFaFw0zNjA5MTgxNjIy" +
            "MDFaMA8xDTALBgNVBAMMBGxlYWYwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK" +
            "AoIBAQCYDDpPkMwAekg+t1ABtI7mk+MD4IzVmJ95U7Ir9qkqdjEUul/VDyuV0iZb" +
            "5E1bybdsNJgnpgmCYLmx3krmvNwNonxvUsz9n72iRgW+zgRw5F3eAOHs2NqMy1ke" +
            "E5IZctRb3KzHrVed0E+y8THW3KpLH72enRbmqcVu4FHussBA2+r9ot6MGuPJF6sM" +
            "tXSAvsZ9LkdFJW1HWpQ2V0qGEJLeNrr29gsf0B84OVsecXe5m6AX1Mpmm+ESpxbB" +
            "PNabyDeID4P1zYZwnjqXeQ/4U+OTkb2t0ioKRwyGqcpH281P9mw7uxMSIBFIU6Z3" +
            "JOXjrRZH7s9WeFkl/hgz1ak4SG85AgMBAAGjPDA6MAwGA1UdEwEB/wQCMAAwCwYD" +
            "VR0PBAQDAgeAMB0GA1UdDgQWBBR/xpKVv1uNineTnZJh7wY/nwyE2zANBgkqhkiG" +
            "9w0BAQsFAAOCAQEABNeWOClA7w5F64ORcFt9pY147RHfRh7e9wy6+pb+0WgIuqqS" +
            "oXB+VbqMxhy29u6ki5vSh0fAPeiPXQD9338jELwU0Dai0/zforFMDwPTDFbfOIlt" +
            "CgjbTUl72msZFS+QXLPnW/CEhvliu2qQfRwZkpYvjIT/vEqqIC4W6nswX58JdaUI" +
            "Ph1E2gDarKgmt8EiyotOE6dAmzlUmvrlOhONG5xdEaUcNXEIye3ruBiAdcEk0kTd" +
            "Y9Kryj7xbY3j2lmhmQ4z8zJrxLWgQyKMdLwyaTt8wy3ORv+E16IrMaJoWdX1NR6" +
            "6hAgPYfwPYx4tm9Luu6o0pHj50p27UUTZuyUvEw==";

    /**
     * A self-signed CA certificate with basicConstraints CA:TRUE.
     * Generated with: openssl req -x509 -newkey rsa:2048 -days 3650 -nodes
     *   -subj "/CN=ca" -addext "basicConstraints=critical,CA:TRUE"
     */
    private static final String CA_CERT_BASE64 =
            "MIIC+zCCAeOgAwIBAgIUC/zKaYtAAVmEQ2Kf8wHqT5+W494wDQYJKoZIhvcNAQEL" +
            "BQAwDTELMAkGA1UEAwwCY2EwHhcNMjYwOTIxMTYyMjAxWhcNMzYwOTE4MTYyMjAx" +
            "WjANMQswCQYDVQQDDAJjYTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEB" +
            "AL2/Mz6NmWoGJvgd3xcVEa5bQDZpS7mcel8ukikoVjwHu3ut6ahkZoTT8tnVD3Ry" +
            "FqHWlKKog24F7Q+/kHLdOAK7yrasNbANuOBDBwDoxdj8GiyGlpQXHS4NWRCIYVCg" +
            "7q0JJIZcDm4ckPheGXubaKhJ/8sdLBz2X6Anr86fxxDybZ7Ogg4Lej47j1ShMkzK" +
            "Zfap/Kp6oXWU4WYDKmdeX2XW2SOgbl2sCfLKX5htGf4gfEQrzA4GRxo3oEY0Gmm" +
            "vdCPrPqhGW31508pPgHFWejjgWDcvHJzciO+Fr0lCBpCAV7zCYIBduQrgQD1o387" +
            "YlWp5sx/wevesoctB5PS5/Y0CAwEAAaNTMFEwHQYDVR0OBBYEFAMOP3fzSikhV2QL" +
            "RieS7dD4TwJ7MB8GA1UdIwQYMBaAFAMOP3fzSikhV2QLRieS7dD4TwJ7MA8GA1Ud" +
            "EwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAG+zmxsjCOlVS7LDM3Kcux1X" +
            "EfqE+ONd8svTn9mOCe3as8B+TG29n66yQK8nQ2IP9UVSbISMWy/oPyJ7aZfjwP7W" +
            "eLuxTgHmdoNxfNY+A1AyEtRq3+P8EoQCQX5pLKkMioSj/anihsN29FHuCKteD3i2" +
            "6BEJl2/gvK+TVBVSFZH3aTGksZqE/KhMKM36544dEHQ9ffJMU2UqFoNSKWO4DY3B" +
            "jl4SFAt7YWvKzIbdrPeD1rk+6nAgvcnEYUr+DOLoEZz3fubHo2WyTKKFAFiJU/86" +
            "lXIFEty6IQ2kHBQgId0Vc+u4oSziV+C2USk7jTeCExZgwEO5RVgvXAckk7qE1rU=";

    @Test
    public void testErrorStatus() {
        var client = new KeycloakOIDCClientBuilder().withNewMetadata().endMetadata().build();
        var agg = new KeycloakClientBaseController.KeycloakClientStatusAggregator(client);
        agg.setCondition(KeycloakClientStatusCondition.HAS_ERRORS, true, "some error");
        var status = agg.build();
        var condition = status.getConditions().get(0);
        assertEquals(KeycloakClientStatusCondition.HAS_ERRORS, condition.getType());
        assertEquals(true, condition.getStatus());
        assertEquals("some error", condition.getMessage());

        client.getMetadata().setGeneration(1L);
        client.setStatus(status);
        agg = new KeycloakClientBaseController.KeycloakClientStatusAggregator(client);
        agg.setCondition(KeycloakClientStatusCondition.HAS_ERRORS, false, "");
    }

    @Test
    public void testDisableHostnameVerificationAcceptsEndEntityCert() throws Exception {
        X509Certificate cert = decodeCert(LEAF_CERT_BASE64);
        // must not throw
        assertTrue(KeycloakClientBaseController.disableHostnameVerification("some-host.com", "my-tls-secret", cert));
    }

    @Test
    public void testDisableHostnameVerificationRejectsCACert() throws Exception {
        X509Certificate cert = decodeCert(CA_CERT_BASE64);
        RuntimeException ex = assertThrows(RuntimeException.class,
                () -> KeycloakClientBaseController.disableHostnameVerification("some-host.com", "my-tls-secret", cert));
        assertTrue(ex.getMessage().contains("my-tls-secret"));
        assertTrue(ex.getMessage().contains("CA certificate"));
    }

    /**
     * A leaf certificate with SAN DNS:keycloak.mynamespace.svc.
     * Generated with: openssl req -x509 -newkey rsa:2048 -days 3650 -nodes
     *   -subj "/CN=keycloak" -addext "basicConstraints=critical,CA:FALSE"
     *   -addext "keyUsage=digitalSignature" -addext "subjectAltName=DNS:keycloak.mynamespace.svc"
     */
    private static final String SVC_CERT_BASE64 =
            "MIIDODCCAiCgAwIBAgIUKuXG18JM94y08v3qa2GYnV9m5XEwDQYJKoZIhvcNAQEL" +
            "BQAwEzERMA8GA1UEAwwIa2V5Y2xvYWswHhcNMjYwOTIxMTYzNDQ1WhcNMzYwOTE4" +
            "MTYzNDQ1WjATMREwDwYDVQQDDAhrZXljbG9hazCCASIwDQYJKoZIhvcNAQEBBQAD" +
            "ggEPADCCAQoCggEBALGcQy1J3rnZQXsHhmEHTHbnAxglK29y19rHnw9RfU+26GknS" +
            "+siLhf3xrqyuWeGI14YS80P+z7IGzrQsIzWwjaLo1gO9ucVYzue2Bsdod6AfGtrT" +
            "Nd3wn+3iqSstfX7JQpAbMhz+axb4rg1whUXsrtZb6+eaNPKdNsmNIk8XNcJ+Qtni" +
            "PC5ELHbcutSim0ATpV18O/a7MbC52qPlvCQL5osHVSIycSE/iGH/UfRcd8/WlTyU" +
            "fdEGOIdnr2DLfd6JidfmVmSWTVeDghmRguVj8u2+tUJITCdQmOv/bx5Djo8Q5p7h" +
            "i0c4Q/VxMrDZh/GnsM1aKDhWhy+3mYPnNQOjUECAwEAAaOBgzCBgDAdBgNVHQ4E" +
            "FgQUamRT9eFoCzPIOPhECWQt33T06dwwHwYDVR0jBBgwFoAUamRT9eFoCzPIOPhE" +
            "CWQt33T06dwwDAYDVR0TAQH/BAIwADALBgNVHQ8EBAMCB4AwIwYDVR0RBBwwGoIY" +
            "a2V5Y2xvYWsubXluYW1lc3BhY2Uuc3ZjMA0GCSqGSIb3DQEBCwUAA4IBAQAoreF2" +
            "SAFv0Cf+NPyHSRoHJy8EeNkJxHtjzike1bbtefxJZIKfLnpAAoZg7eKSQ9NB7Alr" +
            "4+uM4DeHEod5VcrhOd+vCX6O9tQuAzk32mRZ/uHsMF0n8pPZFtx2mEspfUkFbHGO" +
            "PJekPOxJdpqjFDtpNofTAoMTflr9+Oqj/bkcp5EcqJ4JOlHeEMjt/V95q4ckAfj8" +
            "RT9U7/SROTTT0mv9U5V+zg61+rkKP0tJZdqE9rM0L34Md9tYoB/u9ZXwLGP6t2q2" +
            "h7AmR6gruisQgWSilRLB9VPumGzQN81kWKK1vDBaSn2uFKNJ6LOQBMYVxESPeQUI" +
            "q/I+XSmXTURR6dZv";

    static Stream<Arguments> certCoversHostnameCases() throws Exception {
        X509Certificate svcCert = decodeCert(SVC_CERT_BASE64);
        X509Certificate leafCert = decodeCert(LEAF_CERT_BASE64);
        return Stream.of(
                // cert with matching SAN → covers the hostname
                Arguments.of(svcCert, "keycloak.mynamespace.svc", true),
                // cert with matching SAN → does not cover a different service hostname
                Arguments.of(svcCert, "keycloak.othernamespace.svc", false),
                // cert with only CN=leaf, no SAN → does not cover a service hostname
                Arguments.of(leafCert, "keycloak.mynamespace.svc", false)
        );
    }

    @ParameterizedTest
    @MethodSource("certCoversHostnameCases")
    public void testCertCoversHostname(X509Certificate cert, String hostname, boolean expected) {
        assertEquals(expected, KeycloakClientBaseController.certCoversHostname(cert, hostname));
    }

    @Test
    public void testDefaultHostnameVerifierUsedWhenCertCoversServiceHostname() throws Exception {
        // SVC_CERT_BASE64 has SAN DNS:keycloak.mynamespace.svc
        assertFalse(KeycloakClientBaseController.disableHostnameVerification("keycloak.mynamespace.svc", "my-tls-secret", decodeCert(SVC_CERT_BASE64)));
    }

    private static X509Certificate decodeCert(String base64) throws Exception {
        byte[] der = Base64.getMimeDecoder().decode(base64);
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        return (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(der));
    }

    // A controller subclass would be picked up as a second CDI bean and break the integration
    // tests, so the Admin API invocation is intercepted on a spy instead of a server.
    private static final class Fixture {

        final KeycloakOIDCClient resource = managedClientResource();
        final KubernetesClient client = mock(KubernetesClient.class);
        final Context<KeycloakOIDCClient> context = mock(Context.class);
        final ClientApi clientApi = mock(ClientApi.class);
        final KeycloakOIDCClientController controller = spy(new KeycloakOIDCClientController());
        final Keycloak keycloak = keycloakWithClientApiV2();
        Resource<Keycloak> keycloakResource;
        // the ServiceAccount of the applied binding, so a test can re-stub its consent
        Resource<ServiceAccount> serviceAccount;

        Fixture() {
            when(client.getKubernetesSerialization()).thenReturn(new KubernetesSerialization(new ObjectMapper(), true));
            when(context.getClient()).thenReturn(client);
            when(context.getPrimaryResource()).thenReturn(resource);
            keycloakResource = stubResource(client, Keycloak.class, "applications", "keycloak");
            when(keycloakResource.get()).thenReturn(keycloak);
            when(keycloakResource.require()).thenReturn(keycloak);
            doAnswer(invocation -> {
                Function<ClientApi, Object> action = invocation.getArgument(3);
                return action.apply(clientApi);
            }).when(controller).invoke(any(), any(), any(), any());
            Config config = mock(Config.class);
            Config.Keycloak keycloakConfig = mock(Config.Keycloak.class);
            when(config.keycloak()).thenReturn(keycloakConfig);
            when(keycloakConfig.pollIntervalSeconds()).thenReturn(300);
            controller.config = config;
        }

        void disableClientAdminApiV2() {
            keycloak.getSpec().getFeatureSpec().setEnabledFeatures(List.of());
        }
    }

    // a successful reconcile has applied the client: the status carries the applied identity,
    // hash and ServiceAccount binding
    private static Fixture appliedClient() throws Exception {
        Fixture applied = new Fixture();
        applied.resource.getSpec().setClient(federatedClientSpec());
        applied.serviceAccount = stubServiceAccount(applied.client, "applications", "workload", consentedServiceAccount());
        Response appliedResponse = okResponse(MANAGED_UUID);
        when(applied.clientApi.createOrUpdateClient(any())).thenReturn(appliedResponse);
        applied.controller.reconcile(applied.resource, applied.context);
        return applied;
    }

    private static KeycloakOIDCClient managedClientResource() {
        // the generation is always set by the API server; without it the status aggregator
        // would carry the existing HasErrors condition forward instead of updating it
        KeycloakOIDCClient resource = new KeycloakOIDCClientBuilder().withNewMetadata().withName("oidc-client")
                .withNamespace("applications").withGeneration(2L).endMetadata().build();
        KeycloakOIDCClientSpec spec = new KeycloakOIDCClientSpec();
        spec.setKeycloakCRName("keycloak");
        spec.setRealm("realm");
        resource.setSpec(spec);
        KeycloakClientStatus status = new KeycloakClientStatus();
        status.setUuid(MANAGED_UUID);
        status.setHash(LAST_APPLIED_HASH);
        status.setConditions(List.of(new KeycloakClientStatusCondition(KeycloakClientStatusCondition.HAS_ERRORS,
                true, "previous error", null, 2L)));
        resource.setStatus(status);
        return resource;
    }

    private static Keycloak keycloakWithClientApiV2() {
        Keycloak keycloak = new Keycloak();
        keycloak.setSpec(new KeycloakSpec());
        keycloak.getSpec().setFeatureSpec(new FeatureSpec());
        keycloak.getSpec().getFeatureSpec().setEnabledFeatures(List.of(KeycloakClientBaseController.CLIENT_ADMIN_API_V2));
        return keycloak;
    }

    private static KeycloakOIDCClientRepresentation clientSpec(String method, String identityProvider,
            String secretRefName, String serviceAccountName, String serviceAccountNamespace) {
        KeycloakOIDCClientRepresentation clientSpec = new KeycloakOIDCClientRepresentation();
        clientSpec.setEnabled(true);
        KeycloakOIDCClientRepresentation.AuthWithSecretRef auth = new KeycloakOIDCClientRepresentation.AuthWithSecretRef();
        auth.setMethod(method);
        auth.setIdentityProvider(identityProvider);
        if (secretRefName != null) {
            SecretKeySelector secretRef = new SecretKeySelector();
            secretRef.setName(secretRefName);
            secretRef.setKey("secret");
            auth.setSecretRef(secretRef);
        }
        if (serviceAccountName != null) {
            KeycloakOIDCClientRepresentation.ServiceAccountRef serviceAccountRef = new KeycloakOIDCClientRepresentation.ServiceAccountRef();
            serviceAccountRef.setNamespace(serviceAccountNamespace);
            serviceAccountRef.setName(serviceAccountName);
            auth.setServiceAccountRef(serviceAccountRef);
        }
        clientSpec.setAuth(auth);
        return clientSpec;
    }

    private static KeycloakOIDCClientRepresentation federatedClientSpec() {
        return federatedClientSpec(null, "workload");
    }

    private static KeycloakOIDCClientRepresentation federatedClientSpec(String serviceAccountNamespace, String serviceAccountName) {
        return clientSpec("federated-jwt", "kubernetes", null, serviceAccountName, serviceAccountNamespace);
    }

    private static KeycloakOIDCClientRepresentation clientSecretSpec() {
        return clientSpec("client-secret", null, "credentials", null, null);
    }

    private static ServiceAccount consentedServiceAccount() {
        ServiceAccount serviceAccount = new ServiceAccount();
        serviceAccount.setMetadata(new ObjectMeta());
        serviceAccount.getMetadata().setAnnotations(Map.of(Constants.ALLOWED_OIDC_CLIENT_ANNOTATION, "applications/oidc-client@realm"));
        return serviceAccount;
    }

    private static ServiceAccount serviceAccountWithoutConsent() {
        ServiceAccount serviceAccount = new ServiceAccount();
        serviceAccount.setMetadata(new ObjectMeta());
        return serviceAccount;
    }

    private static KeycloakOIDCClientController.ServiceAccountAuthorizationException consentWithdrawn() {
        return new KeycloakOIDCClientController.ServiceAccountAuthorizationException("applications", "workload", "consent withdrawn");
    }

    // Deep stubs return null for the parameterized fabric8 DSL, so each level is stubbed explicitly.
    @SuppressWarnings("unchecked")
    private static <T extends HasMetadata> Resource<T> stubResource(KubernetesClient client, Class<T> type, String namespace, String name) {
        MixedOperation<T, KubernetesResourceList<T>, Resource<T>> resources = mock(MixedOperation.class);
        NonNamespaceOperation<T, KubernetesResourceList<T>, Resource<T>> namespaced = mock(NonNamespaceOperation.class);
        Resource<T> resource = mock(Resource.class);
        when(client.resources(type)).thenReturn(resources);
        when(resources.inNamespace(namespace)).thenReturn(namespaced);
        when(namespaced.withName(name)).thenReturn(resource);
        return resource;
    }

    private static Resource<ServiceAccount> stubServiceAccount(KubernetesClient client, String namespace, String name, ServiceAccount serviceAccount) {
        Resource<ServiceAccount> serviceAccountResource = stubResource(client, ServiceAccount.class, namespace, name);
        when(serviceAccountResource.get()).thenReturn(serviceAccount);
        return serviceAccountResource;
    }

    // Both referenced ServiceAccounts share one stubbing chain: re-stubbing client.resources()
    // would replace the chain and lose the first binding.
    @SuppressWarnings("unchecked")
    private static void stubServiceAccounts(KubernetesClient client,
            String firstNamespace, String firstName, ServiceAccount first,
            String secondNamespace, String secondName, ServiceAccount second) {
        MixedOperation<ServiceAccount, KubernetesResourceList<ServiceAccount>, Resource<ServiceAccount>> resources = mock(MixedOperation.class);
        NonNamespaceOperation<ServiceAccount, KubernetesResourceList<ServiceAccount>, Resource<ServiceAccount>> firstNamespaced = mock(NonNamespaceOperation.class);
        NonNamespaceOperation<ServiceAccount, KubernetesResourceList<ServiceAccount>, Resource<ServiceAccount>> secondNamespaced = mock(NonNamespaceOperation.class);
        Resource<ServiceAccount> firstResource = mock(Resource.class);
        Resource<ServiceAccount> secondResource = mock(Resource.class);
        when(client.resources(ServiceAccount.class)).thenReturn(resources);
        when(resources.inNamespace(firstNamespace)).thenReturn(firstNamespaced);
        when(firstNamespaced.withName(firstName)).thenReturn(firstResource);
        when(firstResource.get()).thenReturn(first);
        when(resources.inNamespace(secondNamespace)).thenReturn(secondNamespaced);
        when(secondNamespaced.withName(secondName)).thenReturn(secondResource);
        when(secondResource.get()).thenReturn(second);
    }

    private static void stubSecret(KubernetesClient client, String name, String key, String value) {
        Secret secret = new Secret();
        secret.setMetadata(new ObjectMeta());
        secret.getMetadata().setLabels(Map.of(Constants.KEYCLOAK_KIND_ANNOTATION, "KeycloakOIDCClient"));
        secret.setData(Map.of(key, Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8))));
        when(stubResource(client, Secret.class, "applications", name).get()).thenReturn(secret);
    }

    // what the Admin API returns for a client that exists under the CR's clientId
    private static BaseClientRepresentation remoteClient(String uuid) {
        BaseClientRepresentation remote = new BaseClientRepresentation();
        remote.setUuid(uuid);
        return remote;
    }

    // what the Admin API returns for a federated client that exists under the CR's clientId
    private static BaseClientRepresentation federatedRemoteClient(String uuid, String subject) {
        OIDCClientRepresentation remote = new OIDCClientRepresentation();
        remote.setUuid(uuid);
        OIDCClientRepresentation.Auth auth = new OIDCClientRepresentation.Auth();
        auth.setMethod(KeycloakOIDCClientController.FEDERATED_JWT_METHOD);
        auth.setSubject(subject);
        remote.setAuth(auth);
        return remote;
    }

    private static Response okResponse(String uuid) {
        Response response = mock(Response.class);
        when(response.getStatus()).thenReturn(200);
        BaseClientRepresentation result = new BaseClientRepresentation();
        result.setUuid(uuid);
        when(response.readEntity(BaseClientRepresentation.class)).thenReturn(result);
        return response;
    }

    // one place for the "which requests were sent" assertions: puts, patches
    private static void assertWrites(ClientApi clientApi, int puts, int patches) {
        verify(clientApi, times(puts)).createOrUpdateClient(any());
        verify(clientApi, times(patches)).patchClient(any(InputStream.class));
    }

    // the disable patch is conditional on the applied uuid, so the body is asserted as a whole
    private static void assertDisables(ClientApi clientApi, String uuid) throws Exception {
        ArgumentCaptor<InputStream> patch = ArgumentCaptor.forClass(InputStream.class);
        verify(clientApi).patchClient(patch.capture());
        assertEquals("{\"enabled\":false,\"uuid\":\"%s\"}".formatted(uuid), new String(patch.getValue().readAllBytes(), StandardCharsets.UTF_8));
    }

    // one place for the status assertions: the HasErrors flag and the message parts it must
    // contain; returns the full message
    private static String assertCondition(KeycloakOIDCClient resource, boolean error, String... messageParts) {
        KeycloakClientStatusCondition condition = resource.getStatus().getConditions().stream()
                .filter(candidate -> KeycloakClientStatusCondition.HAS_ERRORS.equals(candidate.getType())).findFirst().orElseThrow();
        assertEquals(error, condition.getStatus());
        String message = condition.getMessage();
        for (String part : messageParts) {
            assertTrue(message.contains(part), "expected the condition message to contain '%s' but was: %s".formatted(part, message));
        }
        return message;
    }

    private static void assertBinding(KeycloakOIDCClient resource, String namespace, String name) {
        KeycloakClientStatus.AppliedServiceAccount binding = resource.getStatus().getAppliedServiceAccount();
        assertEquals(namespace, binding.getNamespace());
        assertEquals(name, binding.getName());
    }

    // runs the reconcile, feeds the thrown error to the error handling, and returns the error
    private static <E extends Exception> E reconcileFailing(Fixture fixture, Class<E> type) throws Exception {
        E error = assertThrows(type, () -> fixture.controller.reconcile(fixture.resource, fixture.context));
        fixture.controller.updateErrorStatus(fixture.resource, fixture.context, error);
        return error;
    }

    // ------------------------------------------------------------------ reconcile

    @Test
    public void anUnchangedPollKeepsTheAppliedIdentityHashAndBinding() throws Exception {
        var applied = appliedClient();
        KeycloakClientStatus.AppliedServiceAccount binding = applied.resource.getStatus().getAppliedServiceAccount();
        assertBinding(applied.resource, "applications", "workload");
        String appliedUuid = applied.resource.getStatus().getUuid();
        String appliedHash = applied.resource.getStatus().getHash();
        // the applied payload names the derived subject and carries no ServiceAccount reference
        ArgumentCaptor<BaseClientRepresentation> appliedRep = ArgumentCaptor.forClass(BaseClientRepresentation.class);
        verify(applied.clientApi).createOrUpdateClient(appliedRep.capture());
        var auth = ((OIDCClientRepresentation) appliedRep.getValue()).getAuth();
        assertEquals("system:serviceaccount:applications:workload", auth.getSubject());
        assertFalse(auth.getAdditionalFields().containsKey("serviceAccountRef"));

        // unchanged poll: no apply runs, so the recorded identity, hash and binding must survive
        applied.controller.reconcile(applied.resource, applied.context);

        assertWrites(applied.clientApi, 1, 0);
        assertEquals(appliedUuid, applied.resource.getStatus().getUuid());
        assertEquals(appliedHash, applied.resource.getStatus().getHash());
        assertEquals(binding, applied.resource.getStatus().getAppliedServiceAccount());
        assertCondition(applied.resource, false);
    }

    // An update acts only on the client this CR applied: the PUT carries the applied uuid for a
    // conditional write, a client re-created under the same clientId is left untouched and the
    // conflict is reported, and a realm without the client gets it re-created.
    @ParameterizedTest(name = "{0}")
    @MethodSource
    void updateActsOnlyOnTheClientTheCRApplied(String name, String remoteRead, int puts, String conflictPart) throws Exception {
        var applied = appliedClient();
        // a spec change makes the update due
        KeycloakOIDCClientRepresentation changed = federatedClientSpec();
        changed.getAuth().setIdentityProvider("kubernetes-other");
        applied.resource.getSpec().setClient(changed);
        if ("absent".equals(remoteRead)) {
            when(applied.clientApi.getClient()).thenThrow(new NotFoundException());
        } else if (remoteRead != null) {
            when(applied.clientApi.getClient()).thenReturn(remoteClient(remoteRead));
        }

        if (conflictPart != null) {
            var conflict = reconcileFailing(applied, RuntimeException.class);
            assertTrue(conflict.getMessage().contains(MANAGED_UUID));
            assertTrue(conflict.getMessage().contains("not updating it"));
        } else {
            applied.controller.reconcile(applied.resource, applied.context);
        }

        assertWrites(applied.clientApi, puts, 0);
        if (conflictPart == null) {
            // the update carries the applied uuid, so the server rejects it if the stored client
            // was replaced after the verifying read
            ArgumentCaptor<BaseClientRepresentation> putBodies = ArgumentCaptor.forClass(BaseClientRepresentation.class);
            verify(applied.clientApi, times(puts)).createOrUpdateClient(putBodies.capture());
            assertEquals(MANAGED_UUID, putBodies.getAllValues().get(1).getUuid());
        }
        assertEquals(MANAGED_UUID, applied.resource.getStatus().getUuid());
        if (conflictPart != null) {
            // the conflict is reported, and the replacement is not disabled by the error handling
            assertCondition(applied.resource, true, conflictPart);
        }
    }

    static List<Arguments> updateActsOnlyOnTheClientTheCRApplied() {
        return List.of(
                Arguments.of("the update PUT carries the applied uuid", null, 2, null),
                Arguments.of("an absent remote client is re-created", "absent", 2, null),
                Arguments.of("a replacement client is left untouched and the conflict is reported", REPLACEMENT_UUID, 1, REPLACEMENT_UUID));
    }

    // A status from before the applied client was recorded carries the hash but no uuid, and an
    // unchanged poll never applies anything that would record it: the CR owns the clientId under
    // the upstream semantics of that build, so the next reconcile adopts the uuid of the client
    // the realm has under it and keeps acting on it.
    @Test
    public void aStatusFromBeforeTheUuidWasRecordedAdoptsTheRemoteClientOnAnUnchangedPoll() throws Exception {
        var applied = appliedClient();
        var binding = applied.resource.getStatus().getAppliedServiceAccount();
        // a status from before the applied client was recorded: hash but no uuid
        applied.resource.getStatus().setUuid(null);
        when(applied.clientApi.getClient()).thenReturn(remoteClient(MANAGED_UUID));

        applied.controller.reconcile(applied.resource, applied.context);

        // the unchanged poll applies nothing: only the adoption read happens, its uuid is recorded,
        // and the recorded binding survives the adoption
        assertWrites(applied.clientApi, 1, 0);
        assertEquals(MANAGED_UUID, applied.resource.getStatus().getUuid());
        assertEquals(binding, applied.resource.getStatus().getAppliedServiceAccount());
    }

    @Test
    public void aStatusFromBeforeTheUuidWasRecordedAdoptsNothingWhileTheRealmHasNoClient() throws Exception {
        var applied = appliedClient();
        applied.resource.getStatus().setUuid(null);
        when(applied.clientApi.getClient()).thenThrow(new NotFoundException());

        applied.controller.reconcile(applied.resource, applied.context);

        assertWrites(applied.clientApi, 1, 0);
        assertNull(applied.resource.getStatus().getUuid());
    }

    @Test
    public void aStatusFromBeforeTheUuidWasRecordedUpdatesWithTheAdoptedUuid() throws Exception {
        var applied = appliedClient();
        applied.resource.getStatus().setUuid(null);
        when(applied.clientApi.getClient()).thenReturn(remoteClient(MANAGED_UUID));
        // a spec change makes the update due
        KeycloakOIDCClientRepresentation changed = federatedClientSpec();
        changed.getAuth().setIdentityProvider("kubernetes-other");
        applied.resource.getSpec().setClient(changed);

        applied.controller.reconcile(applied.resource, applied.context);

        // the update carries the adopted uuid for a conditional write, like any applied client
        ArgumentCaptor<BaseClientRepresentation> putBodies = ArgumentCaptor.forClass(BaseClientRepresentation.class);
        verify(applied.clientApi, times(2)).createOrUpdateClient(putBodies.capture());
        assertEquals(MANAGED_UUID, putBodies.getAllValues().get(1).getUuid());
        assertEquals(MANAGED_UUID, applied.resource.getStatus().getUuid());
    }

    @Test
    public void aNonFederatedStatusFromBeforeTheUuidWasRecordedAdoptsTheRemoteClient() throws Exception {
        var fixture = new Fixture();
        fixture.resource.getSpec().setClient(clientSecretSpec());
        stubSecret(fixture.client, "credentials", "secret", "secret-value");
        Response appliedResponse = okResponse(MANAGED_UUID);
        when(fixture.clientApi.createOrUpdateClient(any())).thenReturn(appliedResponse);
        fixture.controller.reconcile(fixture.resource, fixture.context);
        // a status from before the applied client was recorded: hash but no uuid
        fixture.resource.getStatus().setUuid(null);
        when(fixture.clientApi.getClient()).thenReturn(remoteClient(MANAGED_UUID));

        fixture.controller.reconcile(fixture.resource, fixture.context);

        assertWrites(fixture.clientApi, 1, 0);
        assertEquals(MANAGED_UUID, fixture.resource.getStatus().getUuid());
    }

    @Test
    public void missingClientAdminApiV2FeatureReschedulesThePollAndKeepsTheAppliedClient() throws Exception {
        var fixture = new Fixture();
        fixture.disableClientAdminApiV2();

        var updateControl = fixture.controller.reconcile(fixture.resource, fixture.context);

        assertWrites(fixture.clientApi, 0, 0);
        assertCondition(fixture.resource, true, KeycloakClientBaseController.CLIENT_ADMIN_API_V2);
        // the applied identity and hash survive the feature-off error, so neither the consent
        // re-check nor the disable gate stays bypassed when the feature returns
        assertEquals(MANAGED_UUID, fixture.resource.getStatus().getUuid());
        assertEquals(LAST_APPLIED_HASH, fixture.resource.getStatus().getHash());
        // nothing watches the Keycloak CR, so the poll loop must be kept alive by the reschedule
        assertEquals(Constants.RETRY_DURATION.toMillis(), updateControl.getScheduleDelay().orElseThrow());
    }

    @Test
    public void serviceAccountErrorRecoveryReappliesTheClient() {
        KeycloakClientStatus status = new KeycloakClientStatus();
        status.setUuid(MANAGED_UUID);
        status.setHash(LAST_APPLIED_HASH);
        status.setConditions(List.of(new KeycloakClientStatusCondition(KeycloakClientStatusCondition.HAS_ERRORS,
                true, "consent withdrawn", null, 2L)));

        // a disabled client is re-applied although its hash is unchanged: only a successful apply
        // re-enables it, so an error state with the applied identity must not suppress the update
        assertTrue(KeycloakClientBaseController.shouldUpdateClient(LAST_APPLIED_HASH, status));
        status.setConditions(List.of(new KeycloakClientStatusCondition(KeycloakClientStatusCondition.HAS_ERRORS,
                false, null, null, 2L)));
        assertFalse(KeycloakClientBaseController.shouldUpdateClient(LAST_APPLIED_HASH, status));
    }

    @Test
    public void disablingAManagedClientMakesThePatchConditionalOnTheAppliedUuid() throws Exception {
        ClientApi clientApi = mock(ClientApi.class);

        KeycloakClientBaseController.disableManagedClient(clientApi, MANAGED_UUID);

        assertDisables(clientApi, MANAGED_UUID);
    }

    // A withdrawal of the applied binding disables the managed client even when the desired spec
    // is invalid, unchanged, or rejected by the server: only a reconciliation that applies a spec
    // no longer using the refused binding prevents the disable.
    @ParameterizedTest(name = "{0}")
    @MethodSource
    void consentWithdrawalDespiteAFailingDesiredSpecDisablesTheAppliedClient(String name,
            KeycloakOIDCClientRepresentation desiredSpec, Integer rejectedStatus, int puts) throws Exception {
        var applied = appliedClient();
        if (desiredSpec != null) {
            applied.resource.getSpec().setClient(desiredSpec);
        }
        if (rejectedStatus != null) {
            Response rejected = mock(Response.class);
            when(rejected.getStatus()).thenReturn(rejectedStatus);
            when(rejected.hasEntity()).thenReturn(false);
            when(applied.clientApi.createOrUpdateClient(any())).thenReturn(rejected);
        }
        // consent is withdrawn: the ServiceAccount no longer names this client
        when(applied.serviceAccount.get()).thenReturn(serviceAccountWithoutConsent());
        when(applied.clientApi.getClient()).thenReturn(remoteClient(MANAGED_UUID));

        var refusal = reconcileFailing(applied, KeycloakOIDCClientController.ServiceAccountAuthorizationException.class);

        assertTrue(refusal.getMessage().contains("does not consent"));
        assertWrites(applied.clientApi, puts, 1);
        // the recorded binding survives, so restoring consent re-applies the client
        assertNotNull(applied.resource.getStatus().getAppliedServiceAccount());
    }

    static List<Arguments> consentWithdrawalDespiteAFailingDesiredSpecDisablesTheAppliedClient() {
        return List.of(
                Arguments.of("the desired spec still binds the withdrawn ServiceAccount", null, null, 1),
                // an update combining secretRef with federated-jwt fails the client-side validation
                Arguments.of("the desired spec combines secretRef with federated-jwt",
                        clientSpec("federated-jwt", "kubernetes", "credentials", "workload", null), null, 1),
                // a CRD-valid update reaches the server and is rejected there, nothing is applied
                Arguments.of("the server rejects the desired spec", new KeycloakOIDCClientRepresentation(), 400, 2),
                // serviceAccountRef with a non-federated method fails the client-side validation
                Arguments.of("the desired spec uses a serviceAccountRef with a non-federated method",
                        clientSpec("client-secret", null, null, "workload", null), null, 1));
    }

    // A withdrawal of the recorded binding disables only a client that still uses it: a spec that
    // migrates to another consented ServiceAccount or to a non-federated method is applied
    // instead, and the new binding is recorded. A non-federated apply clears the binding the
    // same way with the consent intact.
    @ParameterizedTest(name = "{0}")
    @MethodSource
    void consentWithdrawalMigratesTheClientOffTheRefusedBinding(String name, Consumer<Fixture> desiredSpec,
            String expectedMethod, String expectedSubject, String expectedBindingNamespace, String expectedBindingName) throws Exception {
        var applied = appliedClient();
        desiredSpec.accept(applied);

        applied.controller.reconcile(applied.resource, applied.context);

        // the migration is applied instead of a disable, and the payload names the new method
        ArgumentCaptor<BaseClientRepresentation> puts = ArgumentCaptor.forClass(BaseClientRepresentation.class);
        verify(applied.clientApi, times(2)).createOrUpdateClient(puts.capture());
        var migration = (OIDCClientRepresentation) puts.getAllValues().get(1);
        assertEquals(expectedMethod, migration.getAuth().getMethod());
        assertEquals(expectedSubject, migration.getAuth().getSubject());
        assertEquals(Boolean.TRUE, migration.getEnabled());
        assertWrites(applied.clientApi, 2, 0);
        if (expectedBindingNamespace != null) {
            assertBinding(applied.resource, expectedBindingNamespace, expectedBindingName);
        } else {
            assertNull(applied.resource.getStatus().getAppliedServiceAccount());
        }
        assertCondition(applied.resource, false);
    }

    static List<Arguments> consentWithdrawalMigratesTheClientOffTheRefusedBinding() {
        return List.of(
                Arguments.of("to another consented ServiceAccount", (Consumer<Fixture>) fixture -> {
                    fixture.resource.getSpec().setClient(federatedClientSpec("orders", "other-workload"));
                    stubServiceAccounts(fixture.client, "applications", "workload", serviceAccountWithoutConsent(),
                            "orders", "other-workload", consentedServiceAccount());
                }, "federated-jwt", "system:serviceaccount:orders:other-workload", "orders", "other-workload"),
                Arguments.of("to a non-federated method", (Consumer<Fixture>) fixture -> {
                    when(fixture.serviceAccount.get()).thenReturn(serviceAccountWithoutConsent());
                    fixture.resource.getSpec().setClient(clientSecretSpec());
                    stubSecret(fixture.client, "credentials", "secret", "secret-value");
                }, "client-secret", null, null, null),
                Arguments.of("to a non-federated method with the consent intact", (Consumer<Fixture>) fixture -> {
                    fixture.resource.getSpec().setClient(clientSecretSpec());
                    stubSecret(fixture.client, "credentials", "secret", "secret-value");
                }, "client-secret", null, null, null));
    }

    // The refusal of a desired binding is an invalid desired spec: the applied client stays as it
    // is, because only a withdrawal of the binding recorded in the status disables it.
    @ParameterizedTest(name = "{0}")
    @MethodSource
    void refusedDesiredBindingLeavesTheAppliedClientUntouched(String name, String serviceAccountNamespace, String serviceAccountName) throws Exception {
        var applied = appliedClient();
        applied.resource.getSpec().setClient(federatedClientSpec(serviceAccountNamespace, serviceAccountName));
        stubServiceAccounts(applied.client,
                "applications", "workload", consentedServiceAccount(),
                serviceAccountNamespace, serviceAccountName, serviceAccountWithoutConsent());
        // the applied client is readable: a disable of it would be observable, so the refusal of
        // a mere desired binding must not disable it
        when(applied.clientApi.getClient()).thenReturn(remoteClient(MANAGED_UUID));

        reconcileFailing(applied, KeycloakOIDCClientController.ServiceAccountAuthorizationException.class);

        assertWrites(applied.clientApi, 1, 0);
        assertCondition(applied.resource, true, "does not consent");
        // the applied binding survives the error state, so a later withdrawal of it still disables
        assertBinding(applied.resource, "applications", "workload");
    }

    static List<Arguments> refusedDesiredBindingLeavesTheAppliedClientUntouched() {
        return List.of(
                Arguments.of("another ServiceAccount refuses its consent", "orders", "other-workload"),
                // the name alone does not identify the applied binding: another namespace differs
                Arguments.of("the same name in another namespace refuses", "orders", "workload"));
    }

    // A first apply may adopt a clientId, so it fails closed: a federated CR never takes over an
    // existing client and a refused consent creates nothing; a consented federated CR with an
    // empty realm and any non-federated CR write the client as before.
    @ParameterizedTest(name = "{0}")
    @MethodSource
    void firstApplyFailsClosedForAFederatedClient(String name, Consumer<Fixture> given,
            Class<? extends Exception> expected, String messagePart, String appliedUuid, boolean federatedBinding) throws Exception {
        var fixture = new Fixture();
        // no client applied yet
        fixture.resource.getStatus().setUuid(null);
        fixture.resource.getStatus().setHash(null);
        given.accept(fixture);

        if (expected != null) {
            var error = reconcileFailing(fixture, expected);
            assertTrue(error.getMessage().contains(messagePart));
            assertWrites(fixture.clientApi, 0, 0);
            assertCondition(fixture.resource, true, messagePart);
        } else {
            fixture.controller.reconcile(fixture.resource, fixture.context);
            assertWrites(fixture.clientApi, 1, 0);
            assertEquals(appliedUuid, fixture.resource.getStatus().getUuid());
        }
        if (federatedBinding) {
            assertBinding(fixture.resource, "applications", "workload");
        }
    }

    static List<Arguments> firstApplyFailsClosedForAFederatedClient() {
        Response created = okResponse("new-uuid");
        Response updated = okResponse("existing-uuid");
        return List.of(
                // the consent grants the binding, but the existing client was not created by
                // this CR: nothing is written and the conflict is reported
                Arguments.of("an existing client is not taken over", (Consumer<Fixture>) fixture -> {
                    fixture.resource.getSpec().setClient(federatedClientSpec());
                    stubServiceAccount(fixture.client, "applications", "workload", consentedServiceAccount());
                    when(fixture.clientApi.getClient()).thenReturn(remoteClient("someone-elses-uuid"));
                }, RuntimeException.class, "already exists and was not created by this CR", null, false),
                Arguments.of("a refused consent creates nothing", (Consumer<Fixture>) fixture -> {
                    fixture.resource.getSpec().setClient(federatedClientSpec());
                    stubServiceAccount(fixture.client, "applications", "workload", serviceAccountWithoutConsent());
                }, KeycloakOIDCClientController.ServiceAccountAuthorizationException.class, "does not consent", null, false),
                Arguments.of("a consented federated client is created when the realm has none", (Consumer<Fixture>) fixture -> {
                    fixture.resource.getSpec().setClient(federatedClientSpec());
                    stubServiceAccount(fixture.client, "applications", "workload", consentedServiceAccount());
                    when(fixture.clientApi.getClient()).thenThrow(new NotFoundException());
                    when(fixture.clientApi.createOrUpdateClient(any())).thenReturn(created);
                }, null, null, "new-uuid", true),
                // upstream behavior for non-federated clients: the PUT creates or updates by clientId
                Arguments.of("a non-federated client keeps taking over an existing one", (Consumer<Fixture>) fixture -> {
                    fixture.resource.getSpec().setClient(clientSecretSpec());
                    stubSecret(fixture.client, "credentials", "secret", "secret-value");
                    when(fixture.clientApi.createOrUpdateClient(any())).thenReturn(updated);
                }, null, null, "existing-uuid", false));
    }

    // An unusable desired spec leaves the applied client untouched: the error is reported, the
    // client is neither updated nor disabled, and the recorded binding survives.
    @ParameterizedTest(name = "{0}")
    @MethodSource
    void anUnusableDesiredSpecLeavesTheAppliedClientUntouched(String name, Consumer<Fixture> given,
            Class<? extends Exception> expected, String messagePart) throws Exception {
        var applied = appliedClient();
        given.accept(applied);

        reconcileFailing(applied, expected);

        assertWrites(applied.clientApi, 1, 0);
        assertCondition(applied.resource, true, messagePart);
        assertNotNull(applied.resource.getStatus().getAppliedServiceAccount());
    }

    static List<Arguments> anUnusableDesiredSpecLeavesTheAppliedClientUntouched() {
        return List.of(
                // the desired spec no longer references the ServiceAccount: only the binding
                // recorded at apply time re-checks the consent, and the check fails transiently
                Arguments.of("a transient consent check failure", (Consumer<Fixture>) fixture -> {
                    fixture.resource.getSpec().setClient(new KeycloakOIDCClientRepresentation());
                    when(fixture.serviceAccount.get()).thenThrow(new KubernetesClientException("api server unavailable", 500, null));
                }, KeycloakOIDCClientController.ServiceAccountUnavailableException.class, "could not be checked"),
                Arguments.of("an invalid update with the consent intact", (Consumer<Fixture>) fixture ->
                        fixture.resource.getSpec().setClient(clientSpec("federated-jwt", "kubernetes", "credentials", "workload", null)),
                        IllegalArgumentException.class, "secretRef and secret cannot be used with federated-jwt authentication"));
    }

    // A status written by an older build records identity and hash but no binding: only the
    // unchanged spec proves that the refusal concerns the applied binding, so only it is
    // backfilled, and the very refusal's error handling then disables the client.
    @ParameterizedTest(name = "{0}")
    @MethodSource
    void legacyStatusBackfillsTheBindingOnlyFromAnUnchangedSpec(String name, Consumer<Fixture> given,
            boolean backfilled, boolean enforced) throws Exception {
        var applied = appliedClient();
        // a status written by an older build: identity and hash, but no recorded binding
        applied.resource.getStatus().setAppliedServiceAccount(null);
        given.accept(applied);

        if (!enforced) {
            // unchanged poll: no apply runs, but the binding of the still-applied spec is recorded
            applied.controller.reconcile(applied.resource, applied.context);
            assertWrites(applied.clientApi, 1, 0);
        } else {
            var refusal = assertThrows(KeycloakOIDCClientController.ServiceAccountAuthorizationException.class,
                    () -> applied.controller.reconcile(applied.resource, applied.context));
            if (backfilled) {
                assertBinding(applied.resource, "applications", "workload");
            }
            applied.controller.updateErrorStatus(applied.resource, applied.context, refusal);
            if (backfilled) {
                // the binding was recorded, so the same reconcile's error handling disables the
                // client: one reconcile in total
                assertDisables(applied.clientApi, MANAGED_UUID);
            } else {
                assertNull(applied.resource.getStatus().getAppliedServiceAccount());
                assertWrites(applied.clientApi, 1, 0);
            }
        }
        if (backfilled) {
            assertBinding(applied.resource, "applications", "workload");
            if (!enforced) {
                assertCondition(applied.resource, false);
            }
        } else {
            assertCondition(applied.resource, true);
        }
    }

    static List<Arguments> legacyStatusBackfillsTheBindingOnlyFromAnUnchangedSpec() {
        return List.of(
                Arguments.of("a withdrawn consent is enforced", (Consumer<Fixture>) fixture -> {
                    when(fixture.serviceAccount.get()).thenReturn(serviceAccountWithoutConsent());
                    when(fixture.clientApi.getClient()).thenReturn(remoteClient(MANAGED_UUID));
                }, true, true),
                // the spec no longer matches the applied client, so its binding proves nothing
                Arguments.of("a changed spec backfills nothing", (Consumer<Fixture>) fixture -> {
                    fixture.resource.getSpec().setClient(federatedClientSpec("orders", "other-workload"));
                    stubServiceAccounts(fixture.client, "applications", "workload", consentedServiceAccount(),
                            "orders", "other-workload", serviceAccountWithoutConsent());
                }, false, true),
                Arguments.of("an unchanged poll backfills the binding", (Consumer<Fixture>) fixture -> {}, true, false));
    }

    @Test
    public void consentWithdrawalAfterAnUnchangedPollOrAnUnrelatedErrorDisablesTheClient() throws Exception {
        var applied = appliedClient();
        when(applied.clientApi.getClient()).thenReturn(remoteClient(MANAGED_UUID));

        // an unchanged poll and an unrelated error state keep the recorded binding in place, so
        // a withdrawal reached through the error handling still disables the managed client
        applied.controller.reconcile(applied.resource, applied.context);
        applied.controller.updateErrorStatus(applied.resource, applied.context,
                new RuntimeException("A replica of the server is not yet ready. The operation will be retried"));
        applied.controller.updateErrorStatus(applied.resource, applied.context, consentWithdrawn());

        assertDisables(applied.clientApi, MANAGED_UUID);
    }

    @Test
    public void missingFeatureThenWithdrawnConsentDisablesTheClientAfterTheFeatureReturns() throws Exception {
        var fixture = new Fixture();
        KeycloakClientStatus.AppliedServiceAccount binding = new KeycloakClientStatus.AppliedServiceAccount();
        binding.setNamespace("applications");
        binding.setName("workload");
        fixture.resource.getStatus().setAppliedServiceAccount(binding);
        fixture.resource.getSpec().setClient(federatedClientSpec());
        Resource<ServiceAccount> serviceAccountResource = stubServiceAccount(fixture.client, "applications", "workload", consentedServiceAccount());

        // the consent still holds while the feature is off: the error status keeps the applied
        // identity, binding and hash
        fixture.disableClientAdminApiV2();
        fixture.controller.reconcile(fixture.resource, fixture.context);
        assertEquals(MANAGED_UUID, fixture.resource.getStatus().getUuid());
        assertEquals(LAST_APPLIED_HASH, fixture.resource.getStatus().getHash());
        assertEquals(binding, fixture.resource.getStatus().getAppliedServiceAccount());

        // the feature returns while the consent is withdrawn: the recorded binding is re-checked
        // and the applied client is disabled
        fixture.keycloak.getSpec().getFeatureSpec().setEnabledFeatures(List.of(KeycloakClientBaseController.CLIENT_ADMIN_API_V2));
        when(serviceAccountResource.get()).thenReturn(serviceAccountWithoutConsent());
        when(fixture.clientApi.getClient()).thenReturn(remoteClient(MANAGED_UUID));

        reconcileFailing(fixture, KeycloakOIDCClientController.ServiceAccountAuthorizationException.class);

        assertDisables(fixture.clientApi, MANAGED_UUID);
    }

    // ------------------------------------------------------------------ cleanup

    // The finalizer is removed only when there is nothing left to delete: never while the server
    // does not have the feature enabled, because removing it would orphan the applied client. A
    // missing Keycloak CR leaves no server to wait for, so the finalizer is released like upstream
    // did and the applied client may remain.
    @ParameterizedTest(name = "{0}")
    @MethodSource
    void cleanupRemovesTheFinalizerOnlyWhenThereIsNothingLeftToDelete(String name, String appliedUuid,
            boolean featureOff, boolean keycloakMissing, String remoteRead, Integer deleteStatus, boolean deleteSent) throws Exception {
        var fixture = new Fixture();
        if (appliedUuid == null) {
            // a CR that never applied a client, for example because consent was never granted:
            // no identity and no hash
            fixture.resource.getStatus().setUuid(null);
            fixture.resource.getStatus().setHash(null);
        }
        if (featureOff) {
            fixture.disableClientAdminApiV2();
        }
        if (keycloakMissing) {
            when(fixture.keycloakResource.get()).thenReturn(null);
        }
        if ("absent".equals(remoteRead)) {
            when(fixture.clientApi.getClient()).thenThrow(new NotFoundException());
        } else if (remoteRead != null) {
            when(fixture.clientApi.getClient()).thenReturn(remoteClient("no uuid".equals(remoteRead) ? null : remoteRead));
        }
        if (deleteStatus != null) {
            when(fixture.clientApi.deleteClient()).thenReturn(Response.status(deleteStatus).build());
        }

        var deleteControl = fixture.controller.cleanup(fixture.resource, fixture.context);

        if (appliedUuid != null && featureOff) {
            assertFalse(deleteControl.isRemoveFinalizer());
            assertEquals(TimeUnit.SECONDS.toMillis(300), deleteControl.getScheduleDelay().orElseThrow());
        } else {
            assertTrue(deleteControl.isRemoveFinalizer());
        }
        verify(fixture.clientApi, times(deleteSent ? 1 : 0)).deleteClient();
    }

    static List<Arguments> cleanupRemovesTheFinalizerOnlyWhenThereIsNothingLeftToDelete() {
        return List.of(
                Arguments.of("a CR that never applied a client", null, false, false, null, null, false),
                Arguments.of("a CR that never applied a client despite the missing feature", null, true, false, null, null, false),
                Arguments.of("the Keycloak CR is missing, so the finalizer is released", MANAGED_UUID, false, true, null, null, false),
                Arguments.of("the server does not have the feature enabled", MANAGED_UUID, true, false, null, null, false),
                Arguments.of("the applied client is deleted", MANAGED_UUID, false, false, MANAGED_UUID, 204, true),
                Arguments.of("the delete returns 404 for an already gone client", MANAGED_UUID, false, false, MANAGED_UUID, 404, true),
                Arguments.of("the remote client is absent", MANAGED_UUID, false, false, "absent", null, false),
                Arguments.of("a replacement client is not owned by the CR", MANAGED_UUID, false, false, REPLACEMENT_UUID, null, false),
                Arguments.of("a remote client without a uuid is not owned by the CR", MANAGED_UUID, false, false, "no uuid", null, false));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource
    void cleanupFailsClosedWhenTheClientCannotBeReadOrDeleted(String name, String remoteRead, Integer deleteStatus, boolean deleteSent) throws Exception {
        var fixture = new Fixture();
        if ("read error".equals(remoteRead)) {
            when(fixture.clientApi.getClient()).thenThrow(new InternalServerErrorException());
        } else {
            when(fixture.clientApi.getClient()).thenReturn(remoteClient(remoteRead));
            when(fixture.clientApi.deleteClient()).thenReturn(Response.status(deleteStatus).build());
        }

        // the read and the delete are part of the deletion: a failed operation keeps the finalizer,
        // and because the SDK retry gives up on a failing cleanup, the deletion is rescheduled with
        // the poll interval instead of relying on it
        var deleteControl = fixture.controller.cleanup(fixture.resource, fixture.context);

        assertFalse(deleteControl.isRemoveFinalizer());
        assertEquals(TimeUnit.SECONDS.toMillis(300), deleteControl.getScheduleDelay().orElseThrow());
        verify(fixture.clientApi, times(deleteSent ? 1 : 0)).deleteClient();
    }

    static List<Arguments> cleanupFailsClosedWhenTheClientCannotBeReadOrDeleted() {
        return List.of(
                Arguments.of("the client read is denied", "read error", null, false),
                Arguments.of("the delete is denied", MANAGED_UUID, 403, true),
                Arguments.of("the delete fails server-side", MANAGED_UUID, 500, true));
    }

    // A status from before the applied client was recorded carries the hash but no uuid: the CR
    // owns the clientId under the upstream semantics of that build, so the deletion reads the
    // client and then deletes whatever the realm has under it, as before.
    @ParameterizedTest(name = "{0}")
    @MethodSource
    void cleanupOfAStatusFromBeforeTheUuidWasRecordedDeletesByClientId(String name, String remoteRead, boolean deleteSent) throws Exception {
        var fixture = new Fixture();
        // a status from before the applied client was recorded: hash but no uuid
        fixture.resource.getStatus().setUuid(null);
        if ("absent".equals(remoteRead)) {
            when(fixture.clientApi.getClient()).thenThrow(new NotFoundException());
        } else {
            when(fixture.clientApi.getClient()).thenReturn(remoteClient(remoteRead));
            when(fixture.clientApi.deleteClient()).thenReturn(Response.status(204).build());
        }

        var deleteControl = fixture.controller.cleanup(fixture.resource, fixture.context);

        assertTrue(deleteControl.isRemoveFinalizer());
        verify(fixture.clientApi, times(deleteSent ? 1 : 0)).deleteClient();
    }

    static List<Arguments> cleanupOfAStatusFromBeforeTheUuidWasRecordedDeletesByClientId() {
        return List.of(
                Arguments.of("the applied client is deleted", MANAGED_UUID, true),
                Arguments.of("a replacement under the same clientId is deleted too", REPLACEMENT_UUID, true),
                Arguments.of("a remote client without a uuid is deleted too", null, true),
                Arguments.of("an absent remote client deletes nothing", "absent", false));
    }

    // ------------------------------------------------------------------ error status

    // The error handling touches only a client whose recorded binding was withdrawn, and only
    // after the recorded uuid was verified: every other error leaves the client untouched.
    @ParameterizedTest(name = "{0}")
    @MethodSource
    void updateErrorStatusTouchesOnlyTheWithdrawnAppliedClient(String name, Exception error, Consumer<Fixture> given,
            boolean readAttempted, boolean disabled, String[] messageParts, String absentMessagePart) throws Exception {
        var fixture = new Fixture();
        KeycloakClientStatus.AppliedServiceAccount binding = new KeycloakClientStatus.AppliedServiceAccount();
        binding.setNamespace("applications");
        binding.setName("workload");
        fixture.resource.getStatus().setAppliedServiceAccount(binding);
        given.accept(fixture);

        fixture.controller.updateErrorStatus(fixture.resource, fixture.context, error);

        verify(fixture.clientApi, times(readAttempted ? 1 : 0)).getClient();
        if (disabled) {
            assertDisables(fixture.clientApi, MANAGED_UUID);
            verify(fixture.clientApi, never()).createOrUpdateClient(any());
        } else {
            assertWrites(fixture.clientApi, 0, 0);
        }
        // the applied identity and hash survive every error state
        assertEquals(MANAGED_UUID, fixture.resource.getStatus().getUuid());
        assertEquals(LAST_APPLIED_HASH, fixture.resource.getStatus().getHash());
        String message = assertCondition(fixture.resource, true, messageParts);
        if (absentMessagePart != null) {
            assertFalse(message.contains(absentMessagePart));
        }
    }

    static List<Arguments> updateErrorStatusTouchesOnlyTheWithdrawnAppliedClient() {
        return List.of(
                Arguments.of("the applied client is disabled", consentWithdrawn(),
                        (Consumer<Fixture>) fixture -> when(fixture.clientApi.getClient()).thenReturn(remoteClient(MANAGED_UUID)),
                        true, true, new String[]{"consent withdrawn"}, null),
                // a client re-created under the same clientId has a new uuid, so this CR no
                // longer owns it: the conflict stays visible, nothing is disabled
                Arguments.of("a replacement client is left enabled", consentWithdrawn(),
                        (Consumer<Fixture>) fixture -> when(fixture.clientApi.getClient()).thenReturn(remoteClient(REPLACEMENT_UUID)),
                        true, false, new String[]{MANAGED_UUID, REPLACEMENT_UUID}, null),
                Arguments.of("a client absent from the realm is not disabled", consentWithdrawn(),
                        (Consumer<Fixture>) fixture -> when(fixture.clientApi.getClient()).thenThrow(new NotFoundException()),
                        true, false, new String[]{"consent withdrawn"}, null),
                // the failed verification read is reported separately from a failed disable
                Arguments.of("a failed verification read is reported without disabling", consentWithdrawn(),
                        (Consumer<Fixture>) fixture -> when(fixture.clientApi.getClient()).thenThrow(new InternalServerErrorException()),
                        true, false, new String[]{"Failed to read the managed client"}, "Failed to disable the managed client"),
                Arguments.of("an uncheckable consent leaves the client untouched",
                        new KeycloakOIDCClientController.ServiceAccountUnavailableException(
                                "Consent for ServiceAccount applications/workload could not be checked: api server unavailable", null),
                        (Consumer<Fixture>) fixture -> {}, false, false, new String[]{"could not be checked"}, null),
                Arguments.of("an unrelated error keeps the client untouched",
                        new RuntimeException("A replica of the server is not yet ready. The operation will be retried"),
                        (Consumer<Fixture>) fixture -> {}, false, false,
                        new String[]{"A replica of the server is not yet ready"}, null),
                // without the Keycloak CR there is no way to reach the client, so nothing is
                // disabled and the refusal is only reported
                Arguments.of("a missing Keycloak CR disables nothing", consentWithdrawn(),
                        (Consumer<Fixture>) fixture -> when(fixture.keycloakResource.get()).thenReturn(null),
                        false, false, new String[]{"consent withdrawn"}, null));
    }

    // A status that lost the applied identity locks the CR out: the CR applies nothing, the
    // consent pre-check never runs, and cleanup would delete nothing. The derived subject of the
    // refused binding is the only ownership proof left, so a definitive refusal fails closed for
    // exactly the remote client that carries it and reports the conflict for every other.
    @Test
    public void aLostStatusIsLockedOutAndItsWithdrawnClientIsDisabledFailClosed() throws Exception {
        var fixture = new Fixture();
        // a fully lost status: no identity, no hash, no binding
        fixture.resource.getStatus().setUuid(null);
        fixture.resource.getStatus().setHash(null);
        fixture.resource.getSpec().setClient(federatedClientSpec());
        stubServiceAccount(fixture.client, "applications", "workload", serviceAccountWithoutConsent());
        when(fixture.clientApi.getClient()).thenReturn(federatedRemoteClient("remote-uuid", "system:serviceaccount:applications:workload"));

        var refusal = reconcileFailing(fixture, KeycloakOIDCClientController.ServiceAccountAuthorizationException.class);

        assertTrue(refusal.getMessage().contains("does not consent"));
        assertWrites(fixture.clientApi, 0, 1);
        assertDisables(fixture.clientApi, "remote-uuid");
        assertCondition(fixture.resource, true, "so it was disabled");
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource
    void aLostStatusDisablesOnlyTheRemoteClientWithTheDerivedSubject(String name, Consumer<Fixture> given,
            boolean disabled, String[] messageParts) throws Exception {
        var fixture = new Fixture();
        // a fully lost status: no identity, no hash, no binding
        fixture.resource.getStatus().setUuid(null);
        fixture.resource.getStatus().setHash(null);
        given.accept(fixture);

        fixture.controller.updateErrorStatus(fixture.resource, fixture.context, consentWithdrawn());

        if (disabled) {
            assertDisables(fixture.clientApi, "remote-uuid");
        } else {
            assertWrites(fixture.clientApi, 0, 0);
        }
        assertCondition(fixture.resource, true, messageParts);
    }

    static List<Arguments> aLostStatusDisablesOnlyTheRemoteClientWithTheDerivedSubject() {
        return List.of(
                // the remote client carries this CR's derived subject: it was applied by this CR
                // before the status was lost, so the withdrawal disables it
                Arguments.of("the client with the derived subject is disabled",
                        (Consumer<Fixture>) fixture -> when(fixture.clientApi.getClient())
                                .thenReturn(federatedRemoteClient("remote-uuid", "system:serviceaccount:applications:workload")),
                        true, new String[]{"so it was disabled"}),
                // another subject or another method may belong to another CR: nothing is disabled
                // and the conflict is reported
                Arguments.of("a client with another subject is not disabled",
                        (Consumer<Fixture>) fixture -> when(fixture.clientApi.getClient())
                                .thenReturn(federatedRemoteClient("remote-uuid", "system:serviceaccount:orders:other-workload")),
                        false, new String[]{"not disabling it"}),
                Arguments.of("a non-federated client is not disabled",
                        (Consumer<Fixture>) fixture -> when(fixture.clientApi.getClient()).thenReturn(remoteClient("remote-uuid")),
                        false, new String[]{"not disabling it"}),
                Arguments.of("a client absent from the realm is not disabled",
                        (Consumer<Fixture>) fixture -> when(fixture.clientApi.getClient()).thenThrow(new NotFoundException()),
                        false, new String[]{"consent withdrawn"}));
    }
}
