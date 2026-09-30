package org.keycloak.operator.crds.v2alpha1.client;

import org.keycloak.representations.admin.v2.OIDCClientRepresentation;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonPropertyDescription;
import com.fasterxml.jackson.annotation.JsonTypeInfo;
import com.fasterxml.jackson.annotation.JsonTypeInfo.Id;
import io.fabric8.crd.generator.annotation.SchemaSwap;
import io.fabric8.generator.annotation.Required;
import io.fabric8.generator.annotation.ValidationRule;
import io.fabric8.kubernetes.api.model.SecretKeySelector;
import io.sundr.builder.annotations.Buildable;

@JsonTypeInfo(use = Id.NONE)
@Buildable(editableEnabled = false, builderPackage = "io.fabric8.kubernetes.api.builder", lazyCollectionInitEnabled = false)
@SchemaSwap(fieldName = "auth", originalType = KeycloakOIDCClientRepresentation.class, targetType = KeycloakOIDCClientRepresentation.AuthWithSecretRef.class)
public class KeycloakOIDCClientRepresentation extends OIDCClientRepresentation {

    // The controller repeats these checks so an unvalidated CR from a source that bypassed
    // admission, for example a restored backup, still fails closed.
    @ValidationRule(
            value = "!has(self.method) || self.method != 'federated-jwt' || (has(self.serviceAccountRef) && has(self.identityProvider))",
            message = "serviceAccountRef and identityProvider are required with federated-jwt authentication")
    @ValidationRule(
            value = "!has(self.method) || self.method != 'federated-jwt' || !has(self.secretRef)",
            message = "secretRef cannot be used with federated-jwt authentication")
    @ValidationRule(
            value = "!has(self.serviceAccountRef) || (has(self.method) && self.method == 'federated-jwt')",
            message = "serviceAccountRef can only be used with federated-jwt authentication")
    public static class AuthWithSecretRef extends OIDCClientRepresentation.Auth {

        private SecretKeySelector secretRef;

        private ServiceAccountRef serviceAccountRef;

        @JsonPropertyDescription("Secret containing the client secret")
        public SecretKeySelector getSecretRef() {
            return secretRef;
        }

        public void setSecretRef(SecretKeySelector secretRef) {
            this.secretRef = secretRef;
        }

        @JsonPropertyDescription("ServiceAccount whose namespace-scoped identity is used for Federated JWT authentication")
        public ServiceAccountRef getServiceAccountRef() {
            return serviceAccountRef;
        }

        public void setServiceAccountRef(ServiceAccountRef serviceAccountRef) {
            this.serviceAccountRef = serviceAccountRef;
        }

        @JsonIgnore
        @Override
        public String getSecret() {
            return super.getSecret();
        }

        @JsonIgnore
        @Override
        public String getSubject() {
            return super.getSubject();
        }

    }

    public static class ServiceAccountRef {

        @Required
        private String name;
        private String namespace;

        @JsonProperty(required = true)
        @ValidationRule(value = "self != ''", message = "name is required")
        @JsonPropertyDescription("Name of the ServiceAccount")
        public String getName() {
            return name;
        }

        public void setName(String name) {
            this.name = name;
        }

        @JsonPropertyDescription("Namespace of the ServiceAccount; defaults to the KeycloakOIDCClient namespace")
        public String getNamespace() {
            return namespace;
        }

        public void setNamespace(String namespace) {
            this.namespace = namespace;
        }

    }

    @JsonIgnore
    @Override
    public String getProtocol() {
        return super.getProtocol();
    }

    @JsonIgnore
    @Override
    public String getUuid() {
        return super.getUuid();
    }

    @JsonIgnore
    @Override
    public String getClientId() {
        return super.getClientId();
    }

}
