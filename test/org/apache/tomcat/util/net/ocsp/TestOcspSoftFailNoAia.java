/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.net.ocsp;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameter;
import org.junit.runners.Parameterized.Parameters;

import org.apache.catalina.Context;
import org.apache.catalina.startup.Tomcat;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.TesterSupport;
import org.apache.tomcat.util.net.TesterSupport.SimpleServlet;
import org.apache.tomcat.util.net.openssl.OpenSSLStatus;

/*
 * The client certificate (issued by the CRL test CA) does not have an Authority Information Access extension so there
 * is no OCSP responder that can be used to check the revocation status. That should be treated as the OCSP responder
 * being unavailable so the handshake should only complete if soft fail is enabled.
 *
 * How a missing OCSP responder URL is handled is specific to each implementation. This test checks the OCSP handling
 * of the OpenSSL FFM implementation which is only used when OpenSSL trust is configured.
 */
@RunWith(Parameterized.class)
public class TestOcspSoftFailNoAia extends OcspBaseTest {

    @Parameters(name = "{0} with OpenSSL trust {2}: softFail {4}")
    public static Collection<Object[]> parameters() {
        List<Object[]> parameterSets = new ArrayList<>();
        Collection<Object[]> baseData = OcspBaseTest.parameters();

        for (Object[] base : baseData) {
            if (!"OpenSSL-FFM".equals(base[0]) || !((Boolean) base[2]).booleanValue()) {
                continue;
            }
            for (Boolean softFail : booleans) {
                parameterSets.add(new Object[] { base[0], base[1], base[2], base[3], softFail });
            }
        }
        return parameterSets;
    }

    @Parameter(4)
    public boolean softFail;

    @Test
    public void test() throws Exception {
        Assume.assumeFalse(OpenSSLStatus.isBoringSSL() || OpenSSLStatus.isLibreSSLPre35());

        Tomcat tomcat = getTomcatInstance();

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);

        Tomcat.addServlet(ctx, "simple", new SimpleServlet());
        ctx.addServletMappingDecoded("/simple", "simple");

        TesterSupport.initSsl(tomcat, TesterSupport.CA_CRL_CERT_PEM, useOpenSSLTrust);
        SSLHostConfig sslHostConfig = tomcat.getConnector().findSslHostConfigs()[0];
        sslHostConfig.setOcspEnabled(true);
        sslHostConfig.setCertificateVerification("required");
        sslHostConfig.setOcspSoftFail(softFail);
        sslHostConfig.setOcspTimeout(1000);

        TesterSupport.configureClientSsl(false, TesterSupport.CLIENT_CRL_CERT_PEM, TesterSupport.CLIENT_CRL_KEY_PEM);

        tomcat.start();

        try {
            int rc = getUrl("https://localhost:" + getPort() + "/simple", new ByteChunk(), false);
            if (!softFail) {
                Assert.fail("Handshake did not fail when expected to do so.");
            }
            Assert.assertEquals(HttpServletResponse.SC_OK, rc);
        } catch (IOException e) {
            if (softFail) {
                Assert.fail("Handshake failed when not expected to do so.");
            }
        }
    }
}
