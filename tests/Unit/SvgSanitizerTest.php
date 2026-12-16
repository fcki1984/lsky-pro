<?php

namespace Tests\Unit;

use App\Exceptions\UploadException;
use App\Services\SvgSanitizer;
use PHPUnit\Framework\TestCase;

class SvgSanitizerTest extends TestCase
{
    public function test_sanitizes_malicious_svg_while_preserving_vector_graphics(): void
    {
        $sanitizer = new SvgSanitizer();
        $dirty = '<'.'?xml version="1.0"?'.'>
            <'.'?xml-stylesheet type="text/xsl" href="https://evil.example/a.xsl"?'.'>
            <svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 120 80" onload="alert(1)">
                <defs>
                    <linearGradient id="g1"><stop offset="0%" stop-color="#fff"/><stop offset="100%" stop-color="#000"/></linearGradient>
                    <circle id="dot" cx="10" cy="10" r="5"/>
                </defs>
                <style>@import url(https://evil.example/x.css); .box { fill: url(#g1); background: url(https://evil.example/leak); }</style>
                <script>alert("xss")</script>
                <foreignObject width="100" height="100"><body xmlns="http://www.w3.org/1999/xhtml"><img src="x" onerror="alert(2)"/></body></foreignObject>
                <rect class="box" x="0" y="0" width="120" height="80" onclick="alert(3)" style="fill: url(#g1); behavior: expression(alert(4));" />
                <use xlink:href="#dot" />
                <use href="https://evil.example/icon.svg#x" />
                <image href="https://evil.example/track.png" width="10" height="10" />
            </svg>';

        $clean = $sanitizer->sanitize($dirty);

        $this->assertStringNotContainsString('<script', strtolower($clean));
        $this->assertStringNotContainsString('onload', strtolower($clean));
        $this->assertStringNotContainsString('onclick', strtolower($clean));
        $this->assertStringNotContainsString('onerror', strtolower($clean));
        $this->assertStringNotContainsString('foreignobject', strtolower($clean));
        $this->assertStringNotContainsString('xml-stylesheet', strtolower($clean));
        $this->assertStringNotContainsString('evil.example', strtolower($clean));
        $this->assertStringNotContainsString('@import', strtolower($clean));
        $this->assertStringNotContainsString('expression(', strtolower($clean));

        // Safe vector content is preserved.
        $this->assertStringContainsString('<linearGradient id="g1"', $clean);
        $this->assertStringContainsString('url(#g1)', $clean);
        $this->assertStringContainsString('xlink:href="#dot"', $clean);

        [$width, $height] = $sanitizer->extractDimensions($clean);
        $this->assertSame(120, $width);
        $this->assertSame(80, $height);
    }

    public function test_rejects_xxe_doctype_declaration(): void
    {
        $sanitizer = new SvgSanitizer();
        $xxe = '<!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><svg xmlns="http://www.w3.org/2000/svg"><text>&xxe;</text></svg>';

        $this->expectException(UploadException::class);
        $sanitizer->sanitize($xxe);
    }

    public function test_rejects_non_svg_root_element(): void
    {
        $sanitizer = new SvgSanitizer();

        $this->expectException(UploadException::class);
        $sanitizer->sanitize('<html><body><script>alert(1)</script></body></html>');
    }
}
