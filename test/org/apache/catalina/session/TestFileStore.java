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
package org.apache.catalina.session;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.After;
import org.junit.Assert;
import org.junit.Assume;
import org.junit.Before;
import org.junit.Test;

import org.apache.tomcat.unittest.TesterContext;
import org.apache.tomcat.unittest.TesterServletContext;
import org.apache.tomcat.util.http.fileupload.FileUtils;

public class TestFileStore {

    private File baseDir;
    private File storageDir;
    private File outsideSessionFile;
    private FileStore fileStore;


    @Before
    public void setUp() throws IOException {
        baseDir = Files.createTempDirectory("test-file-store").toFile().getCanonicalFile();
        storageDir = new File(baseDir, "sessions");
        Assert.assertTrue(storageDir.mkdir());
        outsideSessionFile = new File(baseDir, "outside.session");
        Assert.assertTrue(outsideSessionFile.createNewFile());

        TesterContext context = new TesterContext();
        context.setServletContext(new TesterServletContext());
        StandardManager manager = new StandardManager();
        manager.setContext(context);
        fileStore = new FileStore();
        fileStore.setManager(manager);
        fileStore.setDirectory(storageDir.getAbsolutePath());
    }


    @After
    public void tearDown() throws IOException {
        FileUtils.deleteDirectory(baseDir);
    }


    @Test
    public void testFileOutsideStorageDirectoryRejected() throws Exception {
        Assert.assertNull(invokeFile("../outside"));
    }


    /**
     * CVE-2022-23181: the location of a session file is checked using its
     * canonical path. The File that is then used to read, write or delete the
     * session must be the canonical File that was checked rather than the
     * original path, else replacing a symbolic link in the original path
     * between the check and the use redirects the I/O outside the storage
     * directory.
     */
    @Test
    public void testSymbolicLinkReplacedAfterCheck() throws Exception {
        File targetSessionFile = new File(storageDir, "target.session");
        Assert.assertTrue(targetSessionFile.createNewFile());
        Path link = new File(storageDir, "link.session").toPath();
        try {
            Files.createSymbolicLink(link, targetSessionFile.toPath());
        } catch (IOException | UnsupportedOperationException e) {
            Assume.assumeNoException("Symbolic links not supported", e);
        }

        // The link points inside the storage directory so the check passes
        File checked = invokeFile("link");
        Assert.assertNotNull(checked);

        // A local attacker replaces the link after the check
        Files.delete(link);
        Files.createSymbolicLink(link, outsideSessionFile.toPath());

        // Use the checked File the same way FileStore.save() does
        try (FileOutputStream fos = new FileOutputStream(checked.getAbsolutePath())) {
            fos.write("session".getBytes(StandardCharsets.ISO_8859_1));
        }

        Assert.assertEquals("Session data was written outside the storage directory",
                0, outsideSessionFile.length());
        Assert.assertTrue("Session data was not written to the checked location",
                targetSessionFile.length() > 0);
    }


    private File invokeFile(String id) throws Exception {
        Method fileMethod = FileStore.class.getDeclaredMethod("file", String.class);
        fileMethod.setAccessible(true);
        return (File) fileMethod.invoke(fileStore, id);
    }
}
