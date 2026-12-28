// SPDX-License-Identifier: LGPL-2.1-or-later
package io.librescrs.dss;

import org.springframework.core.io.support.PathMatchingResourcePatternResolver;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Map;
import java.util.TreeMap;

/** SHA-256 of every source file this archive was built from, by its path in the project. */
final class SourceDigests {

    private static final String ROOT = "service-source/";
    private static final Map<String, String> PACKAGED = read();

    private SourceDigests() {}

    static Map<String, String> packaged() {
        return PACKAGED;
    }

    private static Map<String, String> read() {
        var digests = new TreeMap<String, String>();
        try {
            for (var resource : new PathMatchingResourcePatternResolver().getResources("classpath*:" + ROOT + "**")) {
                String url = resource.getURL().toString();
                if (url.endsWith("/")) {
                    continue;
                }
                byte[] sha256 = MessageDigest.getInstance("SHA-256").digest(resource.getContentAsByteArray());
                digests.put(url.substring(url.lastIndexOf(ROOT) + ROOT.length()), HexFormat.of().formatHex(sha256));
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
        return digests;
    }
}
