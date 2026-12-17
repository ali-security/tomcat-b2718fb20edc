/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.tomcat.util.net;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Collections;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.net.TLSClientHelloExtractor.ExtractorResult;

public class TestTLSClientHelloExtractor {

    @Test
    public void testInputNeedRead01() throws IOException {
        ByteBuffer testInput = ByteBuffer.allocate(1024);
        doTestInputNeedRead(testInput);
    }


    @Test(expected=IOException.class)
    public void testInputMalformed01() throws IOException {
        ByteBuffer testInput = ByteBuffer.allocate(1024);

        // TLS handshake
        testInput.put((byte) 22);
        // TLS 1.0
        testInput.put((byte) 3);
        testInput.put((byte) 1);
        // Record length 0 (correct, but not legal)
        testInput.put((byte) 0);
        testInput.put((byte) 0);

        doTestInputNeedRead(testInput);
    }


    @Test(expected=IOException.class)
    public void testInputMalformed02() throws IOException {
        ByteBuffer testInput = ByteBuffer.allocate(1024);

        // TLS handshake
        testInput.put((byte) 22);
        // TLS 1.0
        testInput.put((byte) 3);
        testInput.put((byte) 1);
        // Record length 4
        testInput.put((byte) 0);
        testInput.put((byte) 4);
        // Type 1 (client hello)
        testInput.put((byte) 1);
        // Client hello size 0 (correct, but not legal)
        testInput.put((byte) 0);
        testInput.put((byte) 0);
        testInput.put((byte) 0);

        doTestInputNeedRead(testInput);
    }


    @Test
    public void testSniHostName() throws Exception {
        ByteBuffer clientHello = createClientHello("foobar", null);
        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(clientHello);
        Assert.assertEquals(ExtractorResult.COMPLETE, extractor.getResult());
        Assert.assertEquals("foobar", extractor.getSNIValue());
    }


    /*
     * RFC 6066 does not permit a trailing period in the SNI host name. Accepting
     * one would allow the TLS handshake to use a different SSLHostConfig than
     * the one associated with the (absolute) host name used by the protocol.
     */
    @Test(expected=IOException.class)
    public void testSniHostNameTrailingPeriod() throws Exception {
        // The JSSE client refuses to send a trailing period so send a host name
        // of the same length and then modify the generated client hello
        ByteBuffer clientHello = createClientHello("foobarx", "foobar.");
        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(clientHello);
        // Expect this to fail
        extractor.getResult();
    }


    private static ByteBuffer createClientHello(String sniHostName, String replacement) throws Exception {
        SSLContext sslContext = SSLContext.getInstance("TLS");
        sslContext.init(null, null, null);
        SSLEngine sslEngine = sslContext.createSSLEngine(sniHostName, 443);
        sslEngine.setUseClientMode(true);
        SSLParameters sslParameters = sslEngine.getSSLParameters();
        sslParameters.setServerNames(Collections.<SNIServerName>singletonList(new SNIHostName(sniHostName)));
        sslEngine.setSSLParameters(sslParameters);

        ByteBuffer clientHello = ByteBuffer.allocate(sslEngine.getSession().getPacketBufferSize());
        sslEngine.beginHandshake();
        sslEngine.wrap(ByteBuffer.allocate(0), clientHello);
        sslEngine.closeOutbound();

        if (replacement != null) {
            byte[] search = sniHostName.getBytes(StandardCharsets.US_ASCII);
            byte[] replace = replacement.getBytes(StandardCharsets.US_ASCII);
            Assert.assertEquals(search.length, replace.length);
            byte[] data = clientHello.array();
            int end = clientHello.position() - search.length;
            boolean replaced = false;
            for (int i = 0; i <= end && !replaced; i++) {
                boolean match = true;
                for (int j = 0; j < search.length && match; j++) {
                    match = data[i + j] == search[j];
                }
                if (match) {
                    System.arraycopy(replace, 0, data, i, replace.length);
                    replaced = true;
                }
            }
            Assert.assertTrue(replaced);
        }

        // Buffer is in write mode as expected by the extractor
        return clientHello;
    }


    public void doTestInputMalformed(ByteBuffer input) throws IOException {
        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(input);
        // Expect this to fail
        extractor.getResult();
    }


    public void doTestInputNeedRead(ByteBuffer input) throws IOException {
        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(input);
        // Expect this to fail
        ExtractorResult result = extractor.getResult();
        Assert.assertEquals(ExtractorResult.NEED_READ, result);
    }
}
