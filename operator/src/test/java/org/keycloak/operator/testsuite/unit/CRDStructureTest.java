package org.keycloak.operator.testsuite.unit;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Set;

import org.keycloak.operator.testsuite.integration.BaseOperatorTest;

import com.fasterxml.jackson.databind.JsonNode;
import io.fabric8.kubernetes.client.utils.Serialization;
import org.junit.jupiter.api.Test;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * @author Vaclav Muzikar <vmuzikar@ibm.com>
 */
public class CRDStructureTest {

	@Test
	public void generatedOIDCCRDDoesNotContainUUIDs() throws IOException {
		assertNoUUIDInCRD("keycloakoidcclients.k8s.keycloak.org-v1.yml");
	}

	@Test
	public void generatedSAMLCRDDoesNotContainUUIDs() throws IOException {
		assertNoUUIDInCRD("keycloaksamlclients.k8s.keycloak.org-v1.yml");
	}

	@Test
	public void generatedOIDCAuthHasOnlySupportedProperties() throws IOException {
		JsonNode authProperties = oidcClientAuth().path("properties");

		assertEquals(Set.of("method", "identityProvider", "certificate", "secretRef", "serviceAccountRef"), propertyNames(authProperties));
		assertEquals(Set.of("name"), stringElements(authProperties.path("serviceAccountRef").path("required")));
		assertEquals(Set.of("name", "namespace"), propertyNames(authProperties.path("serviceAccountRef").path("properties")));
	}

	@Test
	public void generatedOIDCAuthValidatesFederatedMethodCombinations() throws IOException {
		assertEquals(Set.of(
				"!has(self.method) || self.method != 'federated-jwt' || (has(self.serviceAccountRef) && has(self.identityProvider))",
				"!has(self.method) || self.method != 'federated-jwt' || !has(self.secretRef)",
				"!has(self.serviceAccountRef) || (has(self.method) && self.method == 'federated-jwt')"),
				validationRules(oidcClientAuth()));
	}

	@Test
	public void generatedClientStatusCarriesTheAppliedServiceAccountBinding() throws IOException {
		JsonNode statusProperties = oidcClientCRD().path("spec").path("versions").get(0)
				.path("schema").path("openAPIV3Schema").path("properties").path("status").path("properties");

		assertEquals(Set.of("name", "namespace"), propertyNames(statusProperties.path("appliedServiceAccount").path("properties")));
	}

	private static void assertNoUUIDInCRD(String crdFileName) throws IOException {
		Path crdPath = Path.of(BaseOperatorTest.TARGET_KUBERNETES_GENERATED_YML_FOLDER, crdFileName);
		JsonNode crdNode = Serialization.unmarshal(Files.readString(crdPath), JsonNode.class);

		JsonNode firstVersionSpecRoot = crdNode.path("spec").path("versions").get(0)
				.path("schema")
				.path("openAPIV3Schema")
				.path("properties")
				.path("spec");

		// Only validate "spec" schema content and intentionally ignore "status".
		String specSchemaContent = firstVersionSpecRoot.toString();
		assertThat(specSchemaContent, not(containsString("uuid")));
	}

	private static JsonNode oidcClientCRD() throws IOException {
		Path crdPath = Path.of(BaseOperatorTest.TARGET_KUBERNETES_GENERATED_YML_FOLDER, "keycloakoidcclients.k8s.keycloak.org-v1.yml");
		return Serialization.unmarshal(Files.readString(crdPath), JsonNode.class);
	}

	private static JsonNode oidcClientAuth() throws IOException {
		return oidcClientCRD().path("spec").path("versions").get(0)
				.path("schema").path("openAPIV3Schema").path("properties").path("spec")
				.path("properties").path("client").path("properties").path("auth");
	}

	private static Set<String> propertyNames(JsonNode node) {
		Set<String> names = new HashSet<>();
		node.fieldNames().forEachRemaining(names::add);
		return names;
	}

	private static Set<String> stringElements(JsonNode node) {
		Set<String> values = new HashSet<>();
		node.elements().forEachRemaining(element -> values.add(element.asText()));
		return values;
	}

	private static Set<String> validationRules(JsonNode node) {
		Set<String> rules = new HashSet<>();
		node.path("x-kubernetes-validations").elements().forEachRemaining(validation -> rules.add(validation.path("rule").asText()));
		return rules;
	}
}
