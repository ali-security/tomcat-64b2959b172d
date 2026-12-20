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
import java.io.InputStream;

import javax.servlet.ServletConfig;
import javax.servlet.ServletException;
import javax.servlet.ServletOutputStream;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.apache.tomcat.util.net.ocsp.TesterOcspResponder.OcspResponse;

/*
 * Returns a fixed OCSP response for every request. Only responses that do not need to be signed (i.e. responses with a
 * response status other than successful) are supported. The DER encoding of such a response is:
 *
 * OCSPResponse ::= SEQUENCE {
 *    responseStatus         OCSPResponseStatus,
 *    responseBytes          [0] EXPLICIT ResponseBytes OPTIONAL }
 *
 * with responseBytes omitted.
 */
public class TesterOcspResponderServlet extends HttpServlet {

    private static final long serialVersionUID = 1L;

    public static final String INIT_FIXED_RESPONSE = "fixedResponse";

    private static final byte OCSP_RESPONSE_STATUS_TRYLATER = 3;
    private static final byte OCSP_RESPONSE_STATUS_UNAUTHORIZED = 6;

    // Larger than the 100k limit applied by the OpenSSL FFM based OCSP client
    private static final int TOO_LARGE_RESPONSE_SIZE = 128 * 1024;

    private OcspResponse fixedResponse;


    @Override
    public void init(ServletConfig config) throws ServletException {
        super.init(config);
        String value = config.getInitParameter(INIT_FIXED_RESPONSE);
        if (value == null) {
            throw new ServletException("No fixed OCSP response configured");
        }
        fixedResponse = OcspResponse.valueOf(value);
    }


    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        // The request is base64 encoded and passed as the path. The response is fixed so the request is ignored.
        writeFixedResponse(resp);
    }


    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        // The request is passed in the request body. The response is fixed so the request is read and ignored.
        byte[] buf = new byte[1024];
        InputStream is = req.getInputStream();
        while (is.read(buf) > 0) {
            // Ignore any data read
        }
        writeFixedResponse(resp);
    }


    private void writeFixedResponse(HttpServletResponse resp) throws ServletException, IOException {
        byte[] response;
        switch (fixedResponse) {
            case TRY_LATER:
                response = createOcspResponse(OCSP_RESPONSE_STATUS_TRYLATER, 0);
                break;
            case UNAUTHORIZED:
                response = createOcspResponse(OCSP_RESPONSE_STATUS_UNAUTHORIZED, 0);
                break;
            case TOO_LARGE:
                response = createOcspResponse(OCSP_RESPONSE_STATUS_TRYLATER, TOO_LARGE_RESPONSE_SIZE);
                break;
            case INTERNAL_ERROR:
                throw new ServletException("Internal error");
            default:
                throw new ServletException("Unsupported fixed OCSP response [" + fixedResponse + "]");
        }

        resp.setContentType("application/ocsp-response");
        resp.setContentLength(response.length);
        ServletOutputStream sos = resp.getOutputStream();
        sos.write(response);
    }


    /*
     * DER encoded OCSPResponse with the given response status and no response bytes. If the requested length is
     * greater than the length of the encoded response, the encoded response is followed by padding.
     */
    private static byte[] createOcspResponse(byte responseStatus, int length) {
        byte[] encoded = new byte[] { 0x30, 0x03, 0x0A, 0x01, responseStatus };
        if (length <= encoded.length) {
            return encoded;
        }
        byte[] result = new byte[length];
        System.arraycopy(encoded, 0, result, 0, encoded.length);
        return result;
    }
}
