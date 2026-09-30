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

import com.fasterxml.jackson.databind.ObjectMapper;
import io.fabric8.kubernetes.api.model.HasMetadata;
import io.fabric8.kubernetes.api.model.KubernetesResourceList;
import io.fabric8.kubernetes.api.model.ObjectMeta;
import io.fabric8.kubernetes.api.model.Secret;
import io.fabric8.kubernetes.api.model.SecretKeySelector;
import io.fabric8.kubernetes.client.KubernetesClient;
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

    // ------------------------------------------------------------------ fixture

    // A controller subclass would be picked up as a second CDI bean and break the integration
    // tests, so the Admin API invocation is intercepted on a spy instead of a server.
    private static final class Fixture {

        final KeycloakOIDCClient resource = managedClientResource();
        final KubernetesClient client = mock(KubernetesClient.class);
        final Context<KeycloakOIDCClient> context = mock(Context.class);
        final ClientApi clientApi = mock(ClientApi.class);
        final KeycloakOIDCClientController controller = spy(new KeycloakOIDCClientController());
        final Keycloak keycloak = keycloakWithClientApiV2();

        @SuppressWarnings("unchecked")
        final Resource<Keycloak> keycloakResource = mock(Resource.class);

        @SuppressWarnings("unchecked")
        Fixture() {
            when(client.getKubernetesSerialization()).thenReturn(new KubernetesSerialization(new ObjectMapper(), true));
            when(context.getClient()).thenReturn(client);
            when(context.getPrimaryResource()).thenReturn(resource);
            MixedOperation<Keycloak, KubernetesResourceList<Keycloak>, Resource<Keycloak>> keycloaks = mock(MixedOperation.class);
            NonNamespaceOperation<Keycloak, KubernetesResourceList<Keycloak>, Resource<Keycloak>> namespacedKeycloaks = mock(NonNamespaceOperation.class);
            when(client.resources(Keycloak.class)).thenReturn(keycloaks);
            when(keycloaks.inNamespace("applications")).thenReturn(namespacedKeycloaks);
            when(namespacedKeycloaks.withName("keycloak")).thenReturn(keycloakResource);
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

    // a successful reconcile has applied the client: the status carries the applied identity and hash
    private static Fixture appliedClient() throws Exception {
        Fixture applied = new Fixture();
        applied.resource.getSpec().setClient(clientSecretSpec());
        stubSecret(applied.client, "credentials", "secret", "secret-value");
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
        KeycloakSpec spec = new KeycloakSpec();
        FeatureSpec featureSpec = new FeatureSpec();
        featureSpec.setEnabledFeatures(List.of(KeycloakClientBaseController.CLIENT_ADMIN_API_V2));
        spec.setFeatureSpec(featureSpec);
        keycloak.setSpec(spec);
        return keycloak;
    }

    private static KeycloakOIDCClientRepresentation clientSecretSpec() {
        KeycloakOIDCClientRepresentation clientSpec = new KeycloakOIDCClientRepresentation();
        clientSpec.setEnabled(true);
        KeycloakOIDCClientRepresentation.AuthWithSecretRef auth = new KeycloakOIDCClientRepresentation.AuthWithSecretRef();
        auth.setMethod("client-secret");
        auth.setSecretRef(secretRef("credentials", "secret"));
        clientSpec.setAuth(auth);
        return clientSpec;
    }

    private static SecretKeySelector secretRef(String name, String key) {
        SecretKeySelector secretRef = new SecretKeySelector();
        secretRef.setName(name);
        secretRef.setKey(key);
        return secretRef;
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

    // one place for the status assertions: the HasErrors flag and the message parts it must contain
    private static void assertCondition(KeycloakOIDCClient resource, boolean error, String... messageParts) {
        KeycloakClientStatusCondition condition = resource.getStatus().getConditions().stream()
                .filter(candidate -> KeycloakClientStatusCondition.HAS_ERRORS.equals(candidate.getType())).findFirst().orElseThrow();
        assertEquals(error, condition.getStatus());
        for (String part : messageParts) {
            assertTrue(condition.getMessage().contains(part), "expected the condition message to contain '%s' but was: %s".formatted(part, condition.getMessage()));
        }
    }

    // ------------------------------------------------------------------ reconcile

    @Test
    public void uuidAndHashSurviveAnUnchangedPoll() throws Exception {
        var applied = appliedClient();
        String appliedUuid = applied.resource.getStatus().getUuid();
        String appliedHash = applied.resource.getStatus().getHash();

        applied.controller.reconcile(applied.resource, applied.context);

        assertWrites(applied.clientApi, 1, 0);
        assertEquals(appliedUuid, applied.resource.getStatus().getUuid());
        assertEquals(appliedHash, applied.resource.getStatus().getHash());
    }

    @Test
    public void updatePutsCarryTheAppliedUuidForAConditionalWrite() throws Exception {
        var applied = appliedClient();
        // a spec change makes the update due
        applied.resource.getSpec().setClient(clientSecretSpec());
        applied.resource.getSpec().getClient().setEnabled(false);

        applied.controller.reconcile(applied.resource, applied.context);

        // the update carries the applied uuid, so the server rejects it if the stored client
        // was replaced after the verifying read
        ArgumentCaptor<BaseClientRepresentation> puts = ArgumentCaptor.forClass(BaseClientRepresentation.class);
        verify(applied.clientApi, times(2)).createOrUpdateClient(puts.capture());
        assertEquals(MANAGED_UUID, puts.getAllValues().get(1).getUuid());
    }

    @Test
    public void updateWithAReplacedRemoteClientWritesNothingAndReportsTheConflict() throws Exception {
        var applied = appliedClient();
        when(applied.clientApi.getClient()).thenReturn(remoteClient(REPLACEMENT_UUID));
        // a spec change makes the update due
        applied.resource.getSpec().setClient(clientSecretSpec());
        applied.resource.getSpec().getClient().setEnabled(false);

        var conflict = assertThrows(RuntimeException.class, () -> applied.controller.reconcile(applied.resource, applied.context));

        assertTrue(conflict.getMessage().contains(MANAGED_UUID));
        assertTrue(conflict.getMessage().contains(REPLACEMENT_UUID));
        assertTrue(conflict.getMessage().contains("not updating it"));
        // no write happened, only the initial apply
        assertWrites(applied.clientApi, 1, 0);

        applied.controller.updateErrorStatus(applied.resource, applied.context, conflict);

        // the conflict is reported, and the replacement is not touched by the error handling
        assertWrites(applied.clientApi, 1, 0);
        assertCondition(applied.resource, true, REPLACEMENT_UUID);
    }

    @Test
    public void updateRecreatesTheClientWhenTheRemoteClientIsAbsent() throws Exception {
        var applied = appliedClient();
        when(applied.clientApi.getClient()).thenThrow(new NotFoundException());
        applied.resource.getSpec().setClient(clientSecretSpec());
        applied.resource.getSpec().getClient().setEnabled(false);

        applied.controller.reconcile(applied.resource, applied.context);

        assertWrites(applied.clientApi, 2, 0);
        assertEquals(MANAGED_UUID, applied.resource.getStatus().getUuid());
    }

    @Test
    public void nonFederatedFirstApplyKeepsTakingOverAnExistingClient() throws Exception {
        var fixture = new Fixture();
        fixture.resource.getStatus().setUuid(null);
        fixture.resource.getStatus().setHash(null);
        fixture.resource.getSpec().setClient(clientSecretSpec());
        stubSecret(fixture.client, "credentials", "secret", "secret-value");
        Response updated = okResponse("existing-uuid");
        when(fixture.clientApi.createOrUpdateClient(any())).thenReturn(updated);

        fixture.controller.reconcile(fixture.resource, fixture.context);

        // upstream behavior: the PUT creates or updates by clientId, so an existing client is taken over
        assertWrites(fixture.clientApi, 1, 0);
        assertCondition(fixture.resource, false);
    }

    // A status from before the applied client was recorded carries the hash but no uuid, and an
    // unchanged poll never applies anything that would record it: the CR owns the clientId under
    // the upstream semantics of that build, so the next reconcile adopts the uuid of the client
    // the realm has under it and keeps acting on it.
    @Test
    public void aStatusFromBeforeTheUuidWasRecordedAdoptsTheRemoteClientOnAnUnchangedPoll() throws Exception {
        var applied = appliedClient();
        // a status from before the applied client was recorded: hash but no uuid
        applied.resource.getStatus().setUuid(null);
        when(applied.clientApi.getClient()).thenReturn(remoteClient(MANAGED_UUID));

        applied.controller.reconcile(applied.resource, applied.context);

        // the unchanged poll applies nothing: only the adoption read happens, and its uuid is recorded
        assertWrites(applied.clientApi, 1, 0);
        assertEquals(MANAGED_UUID, applied.resource.getStatus().getUuid());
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
        applied.resource.getSpec().setClient(clientSecretSpec());
        applied.resource.getSpec().getClient().setEnabled(false);

        applied.controller.reconcile(applied.resource, applied.context);

        // the update carries the adopted uuid for a conditional write, like any applied client
        ArgumentCaptor<BaseClientRepresentation> puts = ArgumentCaptor.forClass(BaseClientRepresentation.class);
        verify(applied.clientApi, times(2)).createOrUpdateClient(puts.capture());
        assertEquals(MANAGED_UUID, puts.getAllValues().get(1).getUuid());
        assertEquals(MANAGED_UUID, applied.resource.getStatus().getUuid());
    }

    @Test
    public void missingClientAdminApiV2FeatureReschedulesThePollAndKeepsTheAppliedClient() throws Exception {
        var fixture = new Fixture();
        fixture.disableClientAdminApiV2();

        var updateControl = fixture.controller.reconcile(fixture.resource, fixture.context);

        assertWrites(fixture.clientApi, 0, 0);
        assertCondition(fixture.resource, true, KeycloakClientBaseController.CLIENT_ADMIN_API_V2);
        // the applied identity and hash survive the feature-off error, so nothing is re-created or re-sent
        assertEquals(MANAGED_UUID, fixture.resource.getStatus().getUuid());
        assertEquals(LAST_APPLIED_HASH, fixture.resource.getStatus().getHash());
        // nothing watches the Keycloak CR, so the poll loop must be kept alive by the reschedule
        assertEquals(Constants.RETRY_DURATION.toMillis(), updateControl.getScheduleDelay().orElseThrow());
    }

    @Test
    public void errorStatusKeepsTheAppliedClientIdentityAndHash() throws Exception {
        var applied = appliedClient();
        String appliedHash = applied.resource.getStatus().getHash();

        applied.controller.updateErrorStatus(applied.resource, applied.context,
                new RuntimeException("A replica of the server is not yet ready. The operation will be retried"));

        // neither a PUT nor a PATCH happened beyond the initial apply, and the identity and hash survive
        assertWrites(applied.clientApi, 1, 0);
        assertCondition(applied.resource, true, "A replica of the server is not yet ready");
        assertEquals(MANAGED_UUID, applied.resource.getStatus().getUuid());
        assertEquals(appliedHash, applied.resource.getStatus().getHash());
    }

    // ------------------------------------------------------------------ cleanup

    // The finalizer is removed only when there is nothing left to delete: a CR that never
    // applied a client, a client that is already gone, and a client owned by someone else all
    // leave nothing for this CR to delete. A missing Keycloak CR leaves no server to wait for,
    // so the finalizer is released like upstream did and the applied client may remain.
    @ParameterizedTest(name = "{0}")
    @MethodSource
    void cleanupRemovesTheFinalizerWhenThereIsNothingLeftToDelete(String name, Consumer<Fixture> given, boolean deleteSent) throws Exception {
        var fixture = new Fixture();
        given.accept(fixture);

        var deleteControl = fixture.controller.cleanup(fixture.resource, fixture.context);

        verify(fixture.clientApi, times(deleteSent ? 1 : 0)).deleteClient();
        assertTrue(deleteControl.isRemoveFinalizer());
    }

    static List<Arguments> cleanupRemovesTheFinalizerWhenThereIsNothingLeftToDelete() {
        return List.of(
                // a CR that never applied a client must not delete one
                Arguments.of("a CR that never applied a client", (Consumer<Fixture>) fixture -> {
                    fixture.resource.getStatus().setUuid(null);
                    fixture.resource.getStatus().setHash(null);
                }, false),
                Arguments.of("a CR that never applied a client despite the missing feature", (Consumer<Fixture>) fixture -> {
                    fixture.resource.getStatus().setUuid(null);
                    fixture.resource.getStatus().setHash(null);
                    fixture.disableClientAdminApiV2();
                }, false),
                Arguments.of("the Keycloak CR is missing, so the finalizer is released", (Consumer<Fixture>) fixture ->
                        when(fixture.keycloakResource.get()).thenReturn(null), false),
                Arguments.of("the applied client is deleted", (Consumer<Fixture>) fixture -> {
                    when(fixture.clientApi.getClient()).thenReturn(remoteClient(MANAGED_UUID));
                    when(fixture.clientApi.deleteClient()).thenReturn(Response.status(Response.Status.NO_CONTENT).build());
                }, true),
                Arguments.of("the delete returns 404 for an already gone client", (Consumer<Fixture>) fixture -> {
                    when(fixture.clientApi.getClient()).thenReturn(remoteClient(MANAGED_UUID));
                    when(fixture.clientApi.deleteClient()).thenReturn(Response.status(Response.Status.NOT_FOUND).build());
                }, true),
                Arguments.of("the remote client is absent", (Consumer<Fixture>) fixture ->
                        when(fixture.clientApi.getClient()).thenThrow(new NotFoundException()), false),
                Arguments.of("a replacement client is not owned by the CR", (Consumer<Fixture>) fixture ->
                        when(fixture.clientApi.getClient()).thenReturn(remoteClient(REPLACEMENT_UUID)), false),
                Arguments.of("a remote client without a uuid is not owned by the CR", (Consumer<Fixture>) fixture ->
                        when(fixture.clientApi.getClient()).thenReturn(remoteClient(null)), false));
    }

    // A status from before the applied client was recorded carries the hash but no uuid: the CR
    // owns the clientId under the upstream semantics of that build, so the deletion reads the
    // client and then deletes whatever the realm has under it, as before.
    @ParameterizedTest(name = "{0}")
    @MethodSource
    void cleanupOfAStatusFromBeforeTheUuidWasRecordedDeletesByClientId(String name, Consumer<Fixture> given, boolean deleteSent) throws Exception {
        var fixture = new Fixture();
        // a status from before the applied client was recorded: hash but no uuid
        fixture.resource.getStatus().setUuid(null);
        given.accept(fixture);

        var deleteControl = fixture.controller.cleanup(fixture.resource, fixture.context);

        verify(fixture.clientApi, times(deleteSent ? 1 : 0)).deleteClient();
        assertTrue(deleteControl.isRemoveFinalizer());
    }

    static List<Arguments> cleanupOfAStatusFromBeforeTheUuidWasRecordedDeletesByClientId() {
        return List.of(
                Arguments.of("the applied client is deleted", (Consumer<Fixture>) fixture -> {
                    when(fixture.clientApi.getClient()).thenReturn(remoteClient(MANAGED_UUID));
                    when(fixture.clientApi.deleteClient()).thenReturn(Response.status(Response.Status.NO_CONTENT).build());
                }, true),
                Arguments.of("a replacement under the same clientId is deleted too", (Consumer<Fixture>) fixture -> {
                    when(fixture.clientApi.getClient()).thenReturn(remoteClient(REPLACEMENT_UUID));
                    when(fixture.clientApi.deleteClient()).thenReturn(Response.status(Response.Status.NO_CONTENT).build());
                }, true),
                Arguments.of("a remote client without a uuid is deleted too", (Consumer<Fixture>) fixture -> {
                    when(fixture.clientApi.getClient()).thenReturn(remoteClient(null));
                    when(fixture.clientApi.deleteClient()).thenReturn(Response.status(Response.Status.NO_CONTENT).build());
                }, true),
                Arguments.of("an absent remote client deletes nothing", (Consumer<Fixture>) fixture ->
                        when(fixture.clientApi.getClient()).thenThrow(new NotFoundException()), false));
    }

    // The finalizer is kept while the Keycloak CR exists but the server does not have the
    // feature enabled: removing it would orphan the applied client, so cleanup is retried
    // until the feature is enabled and the guarded delete can run.
    @ParameterizedTest(name = "{0}")
    @MethodSource
    void cleanupKeepsTheFinalizerAndKeepsPollingWhileTheAppliedClientCannotBeDeleted(String name, Consumer<Fixture> given) throws Exception {
        var fixture = new Fixture();
        given.accept(fixture);

        var deleteControl = fixture.controller.cleanup(fixture.resource, fixture.context);

        assertFalse(deleteControl.isRemoveFinalizer());
        assertEquals(TimeUnit.SECONDS.toMillis(300), deleteControl.getScheduleDelay().orElseThrow());
        verify(fixture.clientApi, never()).deleteClient();
    }

    static List<Arguments> cleanupKeepsTheFinalizerAndKeepsPollingWhileTheAppliedClientCannotBeDeleted() {
        return List.of(
                Arguments.of("the server does not have the feature enabled", (Consumer<Fixture>) fixture ->
                        fixture.disableClientAdminApiV2()));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource
    void cleanupFailsClosedWhenTheClientCannotBeReadOrDeleted(String name, Consumer<Fixture> given, boolean deleteSent) throws Exception {
        var fixture = new Fixture();
        given.accept(fixture);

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
                Arguments.of("the client read is denied", (Consumer<Fixture>) fixture ->
                        when(fixture.clientApi.getClient()).thenThrow(new InternalServerErrorException()), false),
                Arguments.of("the delete is denied", (Consumer<Fixture>) fixture -> {
                    when(fixture.clientApi.getClient()).thenReturn(remoteClient(MANAGED_UUID));
                    when(fixture.clientApi.deleteClient()).thenReturn(Response.status(Response.Status.FORBIDDEN).build());
                }, true),
                Arguments.of("the delete fails server-side", (Consumer<Fixture>) fixture -> {
                    when(fixture.clientApi.getClient()).thenReturn(remoteClient(MANAGED_UUID));
                    when(fixture.clientApi.deleteClient()).thenReturn(Response.status(Response.Status.INTERNAL_SERVER_ERROR).build());
                }, true));
    }
}
