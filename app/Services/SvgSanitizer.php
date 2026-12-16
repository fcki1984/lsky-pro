<?php

namespace App\Services;

use App\Exceptions\UploadException;
use DOMAttr;
use DOMDocument;
use DOMElement;
use DOMNode;

class SvgSanitizer
{
    /**
     * Allowlist of safe SVG elements (lowercase).
     */
    private const ALLOWED_TAGS = [
        'svg',
        'g',
        'defs',
        'symbol',
        'use',
        'title',
        'desc',
        'path',
        'rect',
        'circle',
        'ellipse',
        'line',
        'polyline',
        'polygon',
        'text',
        'tspan',
        'textpath',
        'lineargradient',
        'radialgradient',
        'stop',
        'pattern',
        'clippath',
        'mask',
        'filter',
        'feblend',
        'fecolormatrix',
        'fecomponenttransfer',
        'fecomposite',
        'feconvolvematrix',
        'fediffuselighting',
        'fedisplacementmap',
        'fedistantlight',
        'fedropshadow',
        'feflood',
        'fefunca',
        'fefuncb',
        'fefuncg',
        'fefuncr',
        'fegaussianblur',
        'femerge',
        'femergenode',
        'femorphology',
        'feoffset',
        'fepointlight',
        'fespecularlighting',
        'fespotlight',
        'fetile',
        'feturbulence',
        'marker',
        'switch',
        'view',
        'style',
        'image',
    ];

    /**
     * Allowlist of safe SVG attributes (lowercase).
     */
    private const ALLOWED_ATTRS = [
        'id',
        'class',
        'style',
        'viewbox',
        'width',
        'height',
        'x',
        'y',
        'x1',
        'y1',
        'x2',
        'y2',
        'cx',
        'cy',
        'r',
        'rx',
        'ry',
        'fx',
        'fy',
        'fr',
        'd',
        'points',
        'pathlength',
        'fill',
        'fill-opacity',
        'fill-rule',
        'stroke',
        'stroke-width',
        'stroke-opacity',
        'stroke-linecap',
        'stroke-linejoin',
        'stroke-miterlimit',
        'stroke-dasharray',
        'stroke-dashoffset',
        'opacity',
        'transform',
        'gradientunits',
        'gradienttransform',
        'spreadmethod',
        'offset',
        'stop-color',
        'stop-opacity',
        'patternunits',
        'patterncontentunits',
        'patterntransform',
        'clip-path',
        'clip-rule',
        'clippathunits',
        'mask',
        'maskunits',
        'maskcontentunits',
        'filter',
        'filterunits',
        'primitiveunits',
        'preserveaspectratio',
        'xmlns',
        'xmlns:xlink',
        'version',
        'baseprofile',
        'font-family',
        'font-size',
        'font-weight',
        'font-style',
        'font-variant',
        'text-anchor',
        'text-decoration',
        'dominant-baseline',
        'alignment-baseline',
        'baseline-shift',
        'letter-spacing',
        'word-spacing',
        'writing-mode',
        'dx',
        'dy',
        'rotate',
        'textlength',
        'lengthadjust',
        'startoffset',
        'marker-start',
        'marker-mid',
        'marker-end',
        'markerwidth',
        'markerheight',
        'refx',
        'refy',
        'orient',
        'markerunits',
        'stddeviation',
        'in',
        'in2',
        'result',
        'mode',
        'type',
        'values',
        'operator',
        'k1',
        'k2',
        'k3',
        'k4',
        'radius',
        'scale',
        'xchannelselector',
        'ychannelselector',
        'flood-color',
        'flood-opacity',
        'lighting-color',
        'surfacescale',
        'specularconstant',
        'specularexponent',
        'diffuseconstant',
        'azimuth',
        'elevation',
        'pointsatx',
        'pointsaty',
        'pointsatz',
        'limitingconeangle',
        'basefrequency',
        'numoctaves',
        'seed',
        'stitchtiles',
        'tablevalues',
        'slope',
        'intercept',
        'amplitude',
        'exponent',
        'kernelmatrix',
        'order',
        'divisor',
        'bias',
        'targetx',
        'targety',
        'edgemode',
        'preservealpha',
        'color',
        'color-interpolation',
        'color-interpolation-filters',
        'display',
        'visibility',
        'overflow',
        'vector-effect',
        'paint-order',
        'shape-rendering',
        'text-rendering',
        'image-rendering',
        'mix-blend-mode',
        'isolation',
        'role',
        'focusable',
        'href',
        'xlink:href',
        'xml:space',
        'xml:lang',
        'lang',
    ];

    /**
     * Sanitize raw SVG content and return clean XML.
     *
     * @throws UploadException
     */
    public function sanitize(string $rawSvg): string
    {
        $rawSvg = trim($rawSvg);
        if ($rawSvg === '') {
            throw new UploadException('SVG 文件内容为空');
        }

        // Reject DOCTYPE / ENTITY declarations to prevent XXE & Billion Laughs attacks.
        if (preg_match('/<!\s*(DOCTYPE|ENTITY)\b/i', $rawSvg)) {
            throw new UploadException('SVG 文件包含不允许的 DTD/实体声明');
        }

        $dom = new DOMDocument('1.0', 'UTF-8');
        $dom->substituteEntities = false;
        $dom->resolveExternals = false;
        $dom->preserveWhiteSpace = true;
        $dom->formatOutput = false;

        $previousLibxmlErrors = libxml_use_internal_errors(true);
        try {
            $loaded = $dom->loadXML($rawSvg, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_COMPACT);
            libxml_clear_errors();
        } finally {
            libxml_use_internal_errors($previousLibxmlErrors);
        }

        if (! $loaded || ! $dom->documentElement) {
            throw new UploadException('无效的 SVG 文件');
        }

        if (strtolower($dom->documentElement->localName ?? '') !== 'svg') {
            throw new UploadException('无效的 SVG 根节点');
        }

        // Remove any top-level processing instructions or comments (e.g. xml-stylesheet).
        $this->removeDisallowedChildNodes($dom, true);
        $this->sanitizeElement($dom->documentElement);

        // Ensure default SVG namespace exists.
        if (! $dom->documentElement->hasAttribute('xmlns')) {
            $dom->documentElement->setAttribute('xmlns', 'http://www.w3.org/2000/svg');
        }

        $clean = $dom->saveXML($dom->documentElement);
        if ($clean === false || trim($clean) === '') {
            throw new UploadException('SVG 文件净化失败');
        }

        return '<'.'?xml version="1.0" encoding="UTF-8"?'.">\n".$clean;
    }

    /**
     * Extract width and height from SVG attributes or viewBox if present.
     *
     * @return array{0: int, 1: int}
     */
    public function extractDimensions(string $sanitizedSvg): array
    {
        $dom = new DOMDocument('1.0', 'UTF-8');
        $previous = libxml_use_internal_errors(true);
        try {
            if (! $dom->loadXML($sanitizedSvg, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING)) {
                return [400, 400];
            }
        } finally {
            libxml_clear_errors();
            libxml_use_internal_errors($previous);
        }

        $root = $dom->documentElement;
        if (! $root) {
            return [400, 400];
        }

        $width = $this->parseDimension($root->getAttribute('width'));
        $height = $this->parseDimension($root->getAttribute('height'));

        if (($width <= 0 || $height <= 0) && $root->hasAttribute('viewBox')) {
            $parts = preg_split('/[\s,]+/', trim($root->getAttribute('viewBox')));
            if (is_array($parts) && count($parts) === 4) {
                $vbW = (int) round((float) $parts[2]);
                $vbH = (int) round((float) $parts[3]);
                if ($vbW > 0 && $vbH > 0) {
                    $width = $width > 0 ? $width : $vbW;
                    $height = $height > 0 ? $height : $vbH;
                }
            }
        }

        return [$width > 0 ? $width : 400, $height > 0 ? $height : 400];
    }

    private function parseDimension(string $value): int
    {
        $value = trim($value);
        if ($value === '' || str_ends_with($value, '%')) {
            return 0;
        }
        if (preg_match('/^([0-9]+(?:\.[0-9]+)?)/', $value, $matches)) {
            return max(0, (int) round((float) $matches[1]));
        }
        return 0;
    }

    private function removeDisallowedChildNodes(DOMNode $parent, bool $isDocumentRoot = false): void
    {
        $children = [];
        foreach ($parent->childNodes as $child) {
            $children[] = $child;
        }

        foreach ($children as $child) {
            if ($child->nodeType === XML_PI_NODE || $child->nodeType === XML_COMMENT_NODE || $child->nodeType === XML_DOCUMENT_TYPE_NODE) {
                $parent->removeChild($child);
                continue;
            }
            if ($isDocumentRoot && $child->nodeType !== XML_ELEMENT_NODE) {
                $parent->removeChild($child);
            }
        }
    }

    private function sanitizeElement(DOMElement $element): void
    {
        $tagName = strtolower($element->localName ?? $element->nodeName);

        // Sanitize attributes on this element.
        $attrsToRemove = [];
        $attrsToUpdate = [];

        if ($element->hasAttributes()) {
            /** @var DOMAttr $attr */
            foreach ($element->attributes as $attr) {
                $attrName = strtolower($attr->nodeName);
                $localName = strtolower($attr->localName ?? $attr->nodeName);
                $value = $attr->value;

                // Never allow event handlers (onload, onerror, onclick, ...).
                if (str_starts_with($localName, 'on') || str_starts_with($attrName, 'on')) {
                    $attrsToRemove[] = $attr->nodeName;
                    continue;
                }

                // Allow aria-* attributes safely, otherwise require strict allowlist.
                $isAria = str_starts_with($attrName, 'aria-') && preg_match('/^aria-[a-z0-9-]+$/', $attrName);
                if (! $isAria && ! in_array($attrName, self::ALLOWED_ATTRS, true)) {
                    $attrsToRemove[] = $attr->nodeName;
                    continue;
                }

                if ($attrName === 'href' || $attrName === 'xlink:href' || $localName === 'href') {
                    if (! $this->isSafeHref($tagName, $value)) {
                        $attrsToRemove[] = $attr->nodeName;
                    }
                    continue;
                }

                if ($attrName === 'style') {
                    $sanitizedStyle = $this->sanitizeCss($value);
                    if ($sanitizedStyle === '') {
                        $attrsToRemove[] = $attr->nodeName;
                    } else {
                        $attrsToUpdate[$attr->nodeName] = $sanitizedStyle;
                    }
                    continue;
                }

                // For presentation/reference attributes like fill, stroke, filter, clip-path, mask, marker-*,
                // block dangerous URI schemes and external url() references.
                if ($this->containsUnsafeUrlOrScheme($value)) {
                    $attrsToRemove[] = $attr->nodeName;
                }
            }
        }

        foreach ($attrsToRemove as $name) {
            $element->removeAttribute($name);
        }
        foreach ($attrsToUpdate as $name => $val) {
            $element->setAttribute($name, $val);
        }

        // Sanitize <style> text content.
        if ($tagName === 'style') {
            $element->textContent = $this->sanitizeCss($element->textContent ?? '');
            return;
        }

        // Recurse through child nodes safely.
        $children = [];
        foreach ($element->childNodes as $child) {
            $children[] = $child;
        }

        foreach ($children as $child) {
            if ($child->nodeType === XML_PI_NODE || $child->nodeType === XML_COMMENT_NODE) {
                $element->removeChild($child);
                continue;
            }

            if ($child instanceof DOMElement) {
                $childTag = strtolower($child->localName ?? $child->nodeName);
                if (! in_array($childTag, self::ALLOWED_TAGS, true)) {
                    $element->removeChild($child);
                    continue;
                }
                $this->sanitizeElement($child);
            }
        }
    }

    private function isSafeHref(string $tagName, string $value): bool
    {
        $trimmed = trim($value);
        if ($trimmed === '') {
            return false;
        }

        // Local fragment references (#id) are safe for <use>, gradients, patterns, <textPath>, etc.
        if (preg_match('/^#[A-Za-z_][A-Za-z0-9_.:-]*$/', $trimmed)) {
            return true;
        }

        // <image> may embed safe raster base64 data URIs (never SVG/HTML/external URLs).
        if ($tagName === 'image') {
            return (bool) preg_match(
                '/^data:image\/(png|jpeg|jpg|gif|webp);base64,[A-Za-z0-9+\/=\r\n\s]+$/i',
                $trimmed
            );
        }

        return false;
    }

    private function containsUnsafeUrlOrScheme(string $value): bool
    {
        $normalized = preg_replace('/[\x00-\x20]+/', '', $value) ?? $value;

        if (preg_match('/(?:javascript|vbscript|livescript|data)\s*:/i', $normalized)) {
            return true;
        }

        if (preg_match_all('/url\s*\(([^)]*)\)/i', $value, $matches)) {
            foreach ($matches[1] as $urlRef) {
                $ref = trim($urlRef, " \t\n\r\0\x0B'\"");
                // Only allow local fragment references url(#id).
                if (! preg_match('/^#[A-Za-z_][A-Za-z0-9_.:-]*$/', $ref)) {
                    return true;
                }
            }
        }

        return false;
    }

    private function sanitizeCss(string $css): string
    {
        // Strip CSS comments to prevent obfuscated payloads like java/* */script:.
        $css = preg_replace('/\/\*.*?\*\//s', '', $css) ?? '';

        // Remove @import, @charset, behavior, -moz-binding, expression().
        $css = preg_replace('/@(?:import|charset)\b[^;]*(?:;|$)/i', '', $css) ?? '';
        $css = preg_replace('/(?:expression|behavior|-moz-binding)\s*\([^)]*\)/i', '', $css) ?? '';
        $css = preg_replace('/(?:javascript|vbscript|data)\s*:/i', '', $css) ?? '';

        // Restrict url(...) in CSS to local #id references only.
        $css = preg_replace_callback('/url\s*\(([^)]*)\)/i', function (array $matches) {
            $ref = trim($matches[1], " \t\n\r\0\x0B'\"");
            if (preg_match('/^#[A-Za-z_][A-Za-z0-9_.:-]*$/', $ref)) {
                return 'url('.$ref.')';
            }
            return 'none';
        }, $css) ?? '';

        return trim($css);
    }
}
