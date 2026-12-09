/*
 * Copyright (c) 2026, WSO2 LLC. (http://www.wso2.com).
 *
 * WSO2 LLC. licenses this file to you under the Apache License,
 * Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License.
 * You may obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package io.ballerina.lib.aws;

import io.ballerina.runtime.api.creators.ValueCreator;
import io.ballerina.runtime.api.utils.StringUtils;
import io.ballerina.runtime.api.values.BMap;
import io.ballerina.runtime.api.values.BString;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Mapping of the Ballerina values to {@link ClientSettings}, and validation of the values.
 */
class ClientSettingsTest {

    static BMap<BString, Object> map(Object... keyValues) {
        BMap<BString, Object> map = ValueCreator.createMapValue();
        for (int i = 0; i < keyValues.length; i += 2) {
            Object value = keyValues[i + 1];
            map.put(StringUtils.fromString((String) keyValues[i]),
                    value instanceof String s ? StringUtils.fromString(s) : value);
        }
        return map;
    }

    private static Object decimal(String seconds) {
        return ValueCreator.createDecimalValue(seconds);
    }

    private static IllegalArgumentException invalid(Object proxy, Object secureSocket, Object timeout, Object retry,
                                                    Object pool) {
        return assertThrows(IllegalArgumentException.class,
                () -> TestSettings.of(proxy, secureSocket, timeout, retry, pool));
    }

    @Test
    void publicSurfaceIsFromAndNoneOnly() {
        assertTrue(Modifier.isPublic(ClientSettings.class.getModifiers()));
        assertTrue(Modifier.isFinal(ClientSettings.class.getModifiers()));
        assertEquals(0, ClientSettings.class.getConstructors().length);
        List<String> publicMethods = Arrays.stream(ClientSettings.class.getDeclaredMethods())
                .filter(m -> Modifier.isPublic(m.getModifiers()))
                .map(Method::getName)
                .sorted()
                .toList();
        assertEquals(List.of("from"), publicMethods);
    }

    @Test
    void nothingSetGivesNone() {
        assertSame(ClientSettings.NONE, TestSettings.of(null, null, null, null, null));
        assertSame(ClientSettings.NONE, ClientSettings.from(null));
        assertSame(ClientSettings.NONE, ClientSettings.from(map("auth", "x")));
        assertTrue(!ClientSettings.NONE.hasHttpClientSettings());
    }

    @Test
    void mapsProxy() {
        ClientSettings settings = TestSettings.of(
                map("host", "proxy.internal", "port", 3128L, "userName", "u", "password", "p"),
                null, null, null, null);
        assertEquals(new ClientSettings.Proxy("proxy.internal", 3128, "u", "p"), settings.proxy());
        assertNull(settings.secureSocket());
        assertNull(settings.timeout());
        assertNull(settings.retry());
        assertNull(settings.pool());
    }

    @Test
    void proxyCredentialsAreOptional() {
        ClientSettings settings = TestSettings.of(map("host", "h", "port", 1L), null, null, null, null);
        assertNull(settings.proxy().userName());
        assertNull(settings.proxy().password());
    }

    @Test
    void mapsSecureSocketDefaults() {
        ClientSettings.SecureSocket socket =
                TestSettings.of(null, map(), null, null, null).secureSocket();
        assertEquals(new ClientSettings.SecureSocket(true, null, null, null, true), socket);
    }

    @Test
    void mapsSecureSocketPemCert() {
        ClientSettings.SecureSocket socket = TestSettings.of(null,
                map("enable", true, "cert", "/etc/ca.pem", "verifyHostName", false), null, null, null).secureSocket();
        assertEquals(new ClientSettings.SecureSocket(true, "/etc/ca.pem", null, null, false), socket);
    }

    @Test
    void mapsSecureSocketTrustStore() {
        ClientSettings.SecureSocket socket = TestSettings.of(null,
                map("cert", map("path", "/etc/trust.p12", "password", "secret")), null, null, null).secureSocket();
        assertEquals(new ClientSettings.SecureSocket(true, null, "/etc/trust.p12", "secret", true), socket);
    }

    @Test
    void mapsSecureSocketDisabled() {
        assertEquals(false, TestSettings.of(null, map("enable", false), null, null, null).secureSocket().enable());
    }

    @Test
    void mapsTimeoutInSeconds() {
        assertEquals(Duration.ofMillis(2500), TestSettings.of(null, null, decimal("2.5"), null, null).timeout());
        assertEquals(Duration.ofSeconds(30), TestSettings.of(null, null, decimal("30"), null, null).timeout());
    }

    @Test
    void mapsRetry() {
        ClientSettings.Retry retry = TestSettings.of(null, null, null,
                map("count", 3L, "interval", decimal("0.5"), "maxWaitInterval", decimal("10"),
                        "statusCodes", ValueCreator.createArrayValue(new long[]{429, 503})),
                null).retry();
        assertEquals(3, retry.count());
        assertEquals(Duration.ofMillis(500), retry.interval());
        assertEquals(Duration.ofSeconds(10), retry.maxWaitInterval());
        assertEquals(List.of(429, 503), retry.statusCodes());
    }

    @Test
    void retryOptionalFieldsDefaultToUnset() {
        ClientSettings.Retry retry = TestSettings.of(null, null, null, map("count", 0L), null).retry();
        assertEquals(0, retry.count());
        assertNull(retry.interval());
        assertNull(retry.maxWaitInterval());
        assertTrue(retry.statusCodes().isEmpty());
    }

    @Test
    void mapsPool() {
        ClientSettings.Pool pool = TestSettings.of(null, null, null, null,
                map("maxActiveConnections", 10L, "waitTime", decimal("1.5"),
                        "minEvictableIdleTime", decimal("60"))).pool();
        assertEquals(10, pool.maxActiveConnections());
        assertEquals(Duration.ofMillis(1500), pool.waitTime());
        assertEquals(Duration.ofSeconds(60), pool.minEvictableIdleTime());
    }

    @Test
    void poolFieldsAreOptional() {
        ClientSettings.Pool pool = TestSettings.of(null, null, null, null, map()).pool();
        assertNull(pool.maxActiveConnections());
        assertNull(pool.waitTime());
        assertNull(pool.minEvictableIdleTime());
    }

    @Test
    void fromReadsTheFiveFieldsOfAConnectionConfig() {
        ClientSettings settings = ClientSettings.from(map(
                "auth", map("accessKeyId", "a"),
                "region", "us-east-1",
                "proxy", map("host", "h", "port", 8080L),
                "secureSocket", map("cert", "ca.pem"),
                "timeout", decimal("5"),
                "retryConfig", map("count", 2L),
                "poolConfig", map("maxActiveConnections", 7L)));
        assertEquals("h", settings.proxy().host());
        assertEquals("ca.pem", settings.secureSocket().certFile());
        assertEquals(Duration.ofSeconds(5), settings.timeout());
        assertEquals(2, settings.retry().count());
        assertEquals(7, settings.pool().maxActiveConnections());
    }

    @Test
    void rejectsInvalidProxy() {
        assertTrue(invalid(map("host", "h", "port", 0L), null, null, null, null).getMessage().contains("'port'"));
        assertTrue(invalid(map("host", "h", "port", 65536L), null, null, null, null).getMessage().contains("65536"));
        assertTrue(invalid(map("host", "h", "port", -1L), null, null, null, null).getMessage().contains("'port'"));
        assertTrue(invalid(map("host", "  ", "port", 80L), null, null, null, null).getMessage().contains("'host'"));
        assertTrue(invalid(map("host", "h", "port", 1L << 40), null, null, null, null).getMessage()
                .contains("out of range"));
    }

    @Test
    void rejectsNonPositiveTimeout() {
        assertTrue(invalid(null, null, decimal("0"), null, null).getMessage().contains("timeout"));
        assertTrue(invalid(null, null, decimal("-1"), null, null).getMessage().contains("timeout"));
    }

    @Test
    void nonPositiveTimeoutMessageShowsDecimalSeconds() {
        assertEquals("Invalid timeout: must be greater than zero, but was 0 seconds",
                invalid(null, null, decimal("0"), null, null).getMessage());
        assertEquals("Invalid timeout: must be greater than zero, but was -1.5 seconds",
                invalid(null, null, decimal("-1.5"), null, null).getMessage());
    }

    @Test
    void rejectsInvalidRetry() {
        assertTrue(invalid(null, null, null, map("count", -1L), null).getMessage().contains("'count'"));
        assertTrue(invalid(null, null, null, map("count", 1L, "interval", decimal("-1")), null).getMessage()
                .contains("retryConfig.interval"));
        assertTrue(invalid(null, null, null, map("count", 1L, "maxWaitInterval", decimal("0")), null).getMessage()
                .contains("retryConfig.maxWaitInterval"));
        assertTrue(invalid(null, null, null,
                map("count", 1L, "interval", decimal("5"), "maxWaitInterval", decimal("1")), null).getMessage()
                .contains("must not be greater"));
        assertTrue(invalid(null, null, null, map("count", 1L,
                "statusCodes", ValueCreator.createArrayValue(new long[]{99})), null).getMessage().contains("99"));
    }

    @Test
    void rejectsInvalidPool() {
        assertTrue(invalid(null, null, null, null, map("maxActiveConnections", 0L)).getMessage()
                .contains("maxActiveConnections"));
        assertTrue(invalid(null, null, null, null, map("waitTime", decimal("-2"))).getMessage()
                .contains("poolConfig.waitTime"));
        assertTrue(invalid(null, null, null, null, map("minEvictableIdleTime", decimal("0"))).getMessage()
                .contains("poolConfig.minEvictableIdleTime"));
    }
}
