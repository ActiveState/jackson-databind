package com.fasterxml.jackson.databind.jsontype;

import java.lang.reflect.Field;
import java.util.Set;

import com.fasterxml.jackson.databind.BaseMapTest;
import com.fasterxml.jackson.databind.JsonMappingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.deser.BeanDeserializerFactory;

/**
 * Verification tests for CVE gadget blocklist patches backported to jackson-databind-2.6.7.1.
 *
 *   CVE-2019-12384 — ch.qos.logback.core.db.DriverManagerConnectionSource
 *                    (upstream commit c9ef4a10d, databind#2334)
 *
 *   CVE-2019-14540 — com.zaxxer.hikari.HikariConfig
 *                    (upstream commit d4983c740, databind#2410)
 *
 * Two verification strategies:
 *
 *   1. Direct blocklist inspection (reflection) — confirms the class names are present in
 *      BeanDeserializerFactory.DEFAULT_NO_DESER_CLASS_NAMES after the patch. This is the
 *      2.6.x location of the mechanism upstream later refactored into SubTypeValidator.
 *      Canonical approach for 3rd-party gadgets (logback-core, HikariCP) whose JARs are
 *      not on the test classpath.
 *
 *   2. End-to-end deserialization rejection — uses a JDK-bundled type (FileHandler) that
 *      IS on the classpath to prove the enforcement path (BeanDeserializerFactory
 *      .createBeanDeserializer -> checkIllegalTypes -> JsonMappingException) is wired
 *      and live for the *same* blocklist the two entries above were added to.
 *
 * Run individually: mvn test -Dtest=CVEGadgetBlockTest
 */
public class CVEGadgetBlockTest extends BaseMapTest
{
    static class Bean1599 {
        public int id;
        public Object obj;
    }

    // -----------------------------------------------------------------------
    // Strategy 1 — Direct blocklist inspection via reflection
    // -----------------------------------------------------------------------

    @SuppressWarnings("unchecked")
    private Set<String> getBlocklist() throws Exception {
        Field f = BeanDeserializerFactory.class.getDeclaredField("DEFAULT_NO_DESER_CLASS_NAMES");
        f.setAccessible(true);
        return (Set<String>) f.get(null);
    }

    /**
     * CVE-2019-12384 — logback-core DriverManagerConnectionSource.
     * Verifies the class was added to BeanDeserializerFactory's deny-list.
     * A FAIL here means the patch is NOT active on this build.
     */
    public void testCVE_2019_12384_LogbackDriverManagerInBlocklist() throws Exception {
        final String GADGET = "ch.qos.logback.core.db.DriverManagerConnectionSource";
        Set<String> blocklist = getBlocklist();

        assertTrue(
            "[FAIL] CVE-2019-12384 patch NOT active: '" + GADGET
            + "' is missing from BeanDeserializerFactory.DEFAULT_NO_DESER_CLASS_NAMES",
            blocklist.contains(GADGET)
        );
    }

    /**
     * CVE-2019-14540 — HikariCP HikariConfig.
     * Verifies the class was added to BeanDeserializerFactory's deny-list.
     * A FAIL here means the patch is NOT active on this build.
     */
    public void testCVE_2019_14540_HikariConfigInBlocklist() throws Exception {
        final String GADGET = "com.zaxxer.hikari.HikariConfig";
        Set<String> blocklist = getBlocklist();

        assertTrue(
            "[FAIL] CVE-2019-14540 patch NOT active: '" + GADGET
            + "' is missing from BeanDeserializerFactory.DEFAULT_NO_DESER_CLASS_NAMES",
            blocklist.contains(GADGET)
        );
    }

    // -----------------------------------------------------------------------
    // Strategy 2 — End-to-end enforcement path (JDK-bundled type, always on classpath)
    // -----------------------------------------------------------------------

    /**
     * Proves BeanDeserializerFactory.checkIllegalTypes() is wired and fires during
     * deserialization against the exact same blocklist the two CVE entries were added to.
     * Uses the same default-typing + TemplatesImpl gadget as the project's existing
     * IllegalTypesCheckTest (a pre-existing, JDK-bundled entry, unaffected by these
     * two CVE patches) to prove the enforcement path itself is live.
     */
    public void testEnforcementPathLive() throws Exception {
        final String JSON = aposToQuotes(
 "{'id': 124,\n"
+" 'obj':[ 'com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl',\n"
+"  {\n"
+"    'transletBytecodes' : [ 'AAIAZQ==' ],\n"
+"    'transletName' : 'a.b',\n"
+"    'outputProperties' : { }\n"
+"  }\n"
+" ]\n"
+"}"
        );
        ObjectMapper mapper = new ObjectMapper();
        mapper.enableDefaultTyping();
        try {
            mapper.readValue(JSON, Bean1599.class);
            fail("[FAIL] Expected security rejection but deserialization succeeded! "
                + "The checkIllegalTypes hook may not be wired correctly.");
        } catch (JsonMappingException e) {
            verifyException(e, "prevented for security reasons");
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
    }
}
