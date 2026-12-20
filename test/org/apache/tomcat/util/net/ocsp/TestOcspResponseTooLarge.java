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

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameter;
import org.junit.runners.Parameterized.Parameters;

import org.apache.tomcat.util.net.ocsp.TesterOcspResponder.OcspResponse;

/*
 * The OCSP responder returns a response that is larger than the maximum response size accepted by the OCSP client of
 * the OpenSSL FFM implementation. Such a response is invalid so the handshake should always fail, even if soft fail is
 * enabled.
 *
 * The maximum response size is specific to the OCSP client of the OpenSSL FFM implementation. That client is only used
 * when OpenSSL trust is configured.
 */
@RunWith(Parameterized.class)
public class TestOcspResponseTooLarge extends OcspBaseTest {

    private static TesterOcspResponder ocspResponder;

    @BeforeClass
    public static void startOcspResponder() throws IOException {
        ocspResponder = new TesterOcspResponder();
        ocspResponder.setFixedResponse(OcspResponse.TOO_LARGE);
        ocspResponder.start();
    }


    @AfterClass
    public static void stopOcspResponder() {
        if (ocspResponder != null) {
            ocspResponder.stop();
            ocspResponder = null;
        }
    }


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
    public Boolean softFail;

    @Test
    public void test() throws Exception {
        try {
            doTest(true, true, ClientCertificateVerification.ENABLED, false, softFail);
            Assert.fail("Handshake did not fail when expected to do so.");
        } catch (IOException e) {
            // Expected
        }
    }
}
