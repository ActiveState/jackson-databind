package com.fasterxml.jackson.databind.jsontype;

import java.lang.reflect.Field;
import java.util.Set;

import com.fasterxml.jackson.annotation.JsonTypeInfo;
import com.fasterxml.jackson.databind.BaseMapTest;
import com.fasterxml.jackson.databind.JsonMappingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.jsontype.impl.SubTypeValidator;

/**
 * Verification tests for CVE gadget blocklist patches backported to jackson-databind-2.2.3.
 *
 *   CVE-2019-12384 — ch.qos.logback.core.db.DriverManagerConnectionSource
 *                    (commit c9ef4a10d, databind#2334)
 *
 *   CVE-2019-14540 — com.zaxxer.hikari.HikariConfig
 *                    (commit d4983c740, databind#2410)
 *
 * Two verification strategies:
 *
 *   1. Direct blocklist inspection (reflection) — confirms the class names are present in
 *      SubTypeValidator.DEFAULT_NO_DESER_CLASS_NAMES after the patch.
 *      Canonical approach for 3rd-party gadgets (logback-core, HikariCP) whose JARs are
 *      not on the test classpath.
 *
 *   2. End-to-end deserialization rejection — uses JDK-bundled types (FileHandler,
 *      UnicastRemoteObject) that ARE on the classpath to prove the enforcement path
 *      (BeanDeserializerFactory._validateSubType -> SubTypeValidator -> JsonMappingException)
 *      is wired and live.
 *
 * JUnit 3 style (extends BaseMapTest -> extends TestCase) to match 2.2.x test conventions.
 * Run individually: mvn test -Dtest=CVEGadgetBlockTest
 */
public class CVEGadgetBlockTest extends BaseMapTest
{
    // Polymorphic wrapper using CLASS-based type info, same pattern as project's
    // existing TestDefaultForObject.java tests.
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
     * CVE-2019-12384 — logback-core DriverManagerConnectionSource.
     * Verifies patch commit c9ef4a10d added the class to SubTypeValidator deny-list.
     * A FAIL here means the patch is NOT active on this build.
     */
    public void testCVE_2019_12384_LogbackDriverManagerInBlocklist() throws Exception {
        final String GADGET = "ch.qos.logback.core.db.DriverManagerConnectionSource";
        Set<String> blocklist = getBlocklist();

        assertTrue(
            "[FAIL] CVE-2019-12384 patch NOT active: '" + GADGET
            + "' is missing from SubTypeValidator.DEFAULT_NO_DESER_CLASS_NAMES",
            blocklist.contains(GADGET)
        );
        System.out.println("[PASS] CVE-2019-12384: '" + GADGET + "' confirmed in deny-list. Patch active.");
    }

    /**
     * CVE-2019-14540 — HikariCP HikariConfig.
     * Verifies patch commit d4983c740 added the class to SubTypeValidator deny-list.
     * A FAIL here means the patch is NOT active on this build.
     */
    public void testCVE_2019_14540_HikariConfigInBlocklist() throws Exception {
        final String GADGET = "com.zaxxer.hikari.HikariConfig";
        Set<String> blocklist = getBlocklist();

        assertTrue(
            "[FAIL] CVE-2019-14540 patch NOT active: '" + GADGET
            + "' is missing from SubTypeValidator.DEFAULT_NO_DESER_CLASS_NAMES",
            blocklist.contains(GADGET)
        );
        System.out.println("[PASS] CVE-2019-14540: '" + GADGET + "' confirmed in deny-list. Patch active.");
    }

    // -----------------------------------------------------------------------
    // Strategy 2 — End-to-end enforcement path (JDK-bundled types, always on classpath)
    // -----------------------------------------------------------------------

    /**
     * Proves BeanDeserializerFactory._validateSubType() is wired and fires during
     * deserialization. Uses java.util.logging.FileHandler (JDK-bundled).
     * If this passes, the enforcement engine is operational end-to-end.
     */
    public void testEnforcementPathLive_JDKFileHandler() throws Exception {
        final String GADGET = "java.util.logging.FileHandler";
        // PolyWrapper.v has @JsonTypeInfo WRAPPER_ARRAY: {"v":["ClassName", {fields}]}
        String json = "{\"v\":[\"" + GADGET + "\",\"/tmp/foobar.txt\"]}";
        ObjectMapper mapper = new ObjectMapper();
        try {
            mapper.readValue(json, PolyWrapper.class);
            fail("[FAIL] Expected security rejection for '" + GADGET + "' but deserialization succeeded! "
                + "The _validateSubType hook may not be wired correctly.");
        } catch (JsonMappingException e) {
            assertTrue(
                "Expected 'prevented for security reasons' in exception message, got: " + e.getMessage(),
                e.getMessage().contains("prevented for security reasons")
            );
            System.out.println("[PASS] Enforcement path live: '" + GADGET
                + "' rejected. Message: " + e.getMessage().split("\n")[0]);
        }
    }

    /**
     * Same enforcement-path proof using java.rmi.server.UnicastRemoteObject.
     */
    public void testEnforcementPathLive_UnicastRemoteObject() throws Exception {
        final String GADGET = "java.rmi.server.UnicastRemoteObject";
        String json = "{\"v\":[\"" + GADGET + "\",{}]}";
        ObjectMapper mapper = new ObjectMapper();
        try {
            mapper.readValue(json, PolyWrapper.class);
            fail("[FAIL] Expected security rejection for '" + GADGET + "' but deserialization succeeded!");
        } catch (JsonMappingException e) {
            assertTrue(
                "Expected 'prevented for security reasons' in exception message, got: " + e.getMessage(),
                e.getMessage().contains("prevented for security reasons")
            );
            System.out.println("[PASS] Enforcement path live: '" + GADGET
                + "' rejected. Message: " + e.getMessage().split("\n")[0]);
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
        System.out.println("[PASS] Safe deserialization unaffected by patch.");
    }
}
