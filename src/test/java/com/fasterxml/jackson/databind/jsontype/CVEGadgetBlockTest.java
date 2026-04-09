package com.fasterxml.jackson.databind.jsontype;

import java.lang.reflect.Field;
import java.util.Set;

import com.fasterxml.jackson.annotation.JsonTypeInfo;
import com.fasterxml.jackson.databind.BaseMapTest;
import com.fasterxml.jackson.databind.JsonMappingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.exc.InvalidDefinitionException;
import com.fasterxml.jackson.databind.jsontype.impl.SubTypeValidator;

/**
 * Verification tests for CVE gadget blocklist patches:
 *
 *   CVE-2019-12384 — ch.qos.logback.core.db.DriverManagerConnectionSource
 *                    (commit c9ef4a10d, databind#2334)
 *
 *   CVE-2019-14540 — com.zaxxer.hikari.HikariConfig
 *                    (commit d4983c740, databind#2410)
 *
 * Two verification strategies are used:
 *
 *   1. Direct blocklist inspection (reflection): reads SubTypeValidator.DEFAULT_NO_DESER_CLASS_NAMES
 *      to confirm both class names were added by the patch. This is the canonical approach used
 *      for 3rd-party gadgets whose JARs are not on the test classpath.
 *
 *   2. End-to-end deserialization rejection: using JDK-bundled types (FileHandler, UnicastRemoteObject)
 *      that ARE on the classpath, to prove the enforcement path (validateSubType → exception) is live.
 */
public class CVEGadgetBlockTest extends BaseMapTest
{
    // Wrapper with CLASS-based type info — same pattern as IllegalTypesCheckTest._testIllegalType()
    static class PolyWrapper {
        @JsonTypeInfo(use = JsonTypeInfo.Id.CLASS, include = JsonTypeInfo.As.WRAPPER_ARRAY)
        public Object v;
    }

    // -----------------------------------------------------------------------
    // Strategy 1 — Direct blocklist inspection via reflection
    // -----------------------------------------------------------------------

    @SuppressWarnings("unchecked")
    private Set<String> getBlocklist() throws Exception {
        Field f = SubTypeValidator.class.getDeclaredField("DEFAULT_NO_DESER_CLASS_NAMES");
        f.setAccessible(true);
        return (Set<String>) f.get(null);
    }

    /**
     * CVE-2019-12384 — verify the logback DriverManagerConnectionSource class name
     * is present in the SubTypeValidator deny-list after patch commit c9ef4a10d.
     */
    public void testCVE_2019_12384_LogbackDriverManagerInBlocklist() throws Exception {
        final String GADGET = "ch.qos.logback.core.db.DriverManagerConnectionSource";
        Set<String> blocklist = getBlocklist();

        assertTrue(
            "[FAIL] CVE-2019-12384 patch NOT active: '" + GADGET +
            "' is missing from SubTypeValidator.DEFAULT_NO_DESER_CLASS_NAMES",
            blocklist.contains(GADGET)
        );
        System.out.println("[PASS] CVE-2019-12384: '" + GADGET + "' is in the deny-list. Patch verified.");
    }

    /**
     * CVE-2019-14540 — verify the HikariCP HikariConfig class name
     * is present in the SubTypeValidator deny-list after patch commit d4983c740.
     */
    public void testCVE_2019_14540_HikariConfigInBlocklist() throws Exception {
        final String GADGET = "com.zaxxer.hikari.HikariConfig";
        Set<String> blocklist = getBlocklist();

        assertTrue(
            "[FAIL] CVE-2019-14540 patch NOT active: '" + GADGET +
            "' is missing from SubTypeValidator.DEFAULT_NO_DESER_CLASS_NAMES",
            blocklist.contains(GADGET)
        );
        System.out.println("[PASS] CVE-2019-14540: '" + GADGET + "' is in the deny-list. Patch verified.");
    }

    // -----------------------------------------------------------------------
    // Strategy 2 — End-to-end enforcement path is live (JDK-bundled types)
    // -----------------------------------------------------------------------

    /**
     * Proves that SubTypeValidator.validateSubType() is actually called and
     * throws the security exception during deserialization, using a JDK class
     * (java.util.logging.FileHandler) that IS on the classpath.
     * If this passes, the enforcement engine itself is working correctly.
     */
    public void testEnforcementPathLive_JDKFileHandler() throws Exception {
        final String GADGET = "java.util.logging.FileHandler";
        String json = aposToQuotes("{'v':['" + GADGET + "','/tmp/foobar.txt']}");
        try {
            objectMapper().readValue(json, PolyWrapper.class);
            fail("[FAIL] Expected security rejection for '" + GADGET + "' but deserialization succeeded!");
        } catch (JsonMappingException e) {
            assertTrue(
                "Expected 'prevented for security reasons', got: " + e.getMessage(),
                e instanceof InvalidDefinitionException &&
                e.getMessage().contains("prevented for security reasons")
            );
            System.out.println("[PASS] Enforcement path live: '" + GADGET +
                "' rejected with: " + e.getMessage().split("\n")[0]);
        }
    }

    /**
     * Same enforcement-path check for java.rmi.server.UnicastRemoteObject (JDK-bundled).
     */
    public void testEnforcementPathLive_UnicastRemoteObject() throws Exception {
        final String GADGET = "java.rmi.server.UnicastRemoteObject";
        String json = aposToQuotes("{'v':['" + GADGET + "',{}]}");
        try {
            objectMapper().readValue(json, PolyWrapper.class);
            fail("[FAIL] Expected security rejection for '" + GADGET + "' but deserialization succeeded!");
        } catch (JsonMappingException e) {
            assertTrue(
                "Expected 'prevented for security reasons', got: " + e.getMessage(),
                e instanceof InvalidDefinitionException &&
                e.getMessage().contains("prevented for security reasons")
            );
            System.out.println("[PASS] Enforcement path live: '" + GADGET +
                "' rejected with: " + e.getMessage().split("\n")[0]);
        }
    }

    // -----------------------------------------------------------------------
    // Sanity — normal deserialization must not be broken by the patch
    // -----------------------------------------------------------------------

    public void testSafeClassStillDeserializes() throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        String json = "{\"value\":42}";
        @SuppressWarnings("unchecked")
        java.util.Map<String, Object> result = mapper.readValue(json, java.util.Map.class);
        assertEquals(42, result.get("value"));
        System.out.println("[PASS] Safe deserialization still works correctly.");
    }
}
