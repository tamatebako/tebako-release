# frozen_string_literal: true

# Copyright (c) 2026 [Ribose Inc](https://www.ribose.com).
# All rights reserved.
# This file is a part of tamatebako

# rubocop:disable Metrics/MethodLength, Metrics/AbcSize, Metrics/CyclomaticComplexity, Metrics/PerceivedComplexity

require "digest"
require "json"

module TebakoRelease
  module Oci
    # The spec 38 §3 artifact model: the classes, the media types, the
    # manifest render/parse shape law, the annotation map, and the tag
    # derivation — the mirror of crates/tebako-oci/src/model.rs so every
    # manifest this gem pushes is one the product readers accept.
    module Model
      MANIFEST_MT = "application/vnd.oci.image.manifest.v1+json"
      EMPTY_CONFIG_MT = "application/vnd.oci.empty.v1+json"
      EMPTY_CONFIG_BYTES = "{}"
      EMPTY_CONFIG_DIGEST = "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"

      ANNOTATION_TITLE = "org.opencontainers.image.title"
      ANNOTATION_NAME = "org.tebako.name"
      ANNOTATION_VERSION = "org.tebako.version"
      ANNOTATION_KIND = "org.tebako.kind"
      ANNOTATION_TRIPLET = "org.tebako.triplet"
      ANNOTATION_ENTRYPOINTS = "org.tebako.entrypoints"
      ANNOTATION_RUNTIME_REQUIREMENT = "org.tebako.runtime-requirement"
      ANNOTATION_RUNTIME_SHARD = "org.tebako.runtime.shard"
      ANNOTATION_SIGNATURE_KEYID = "org.tebako.signature.keyid"
      ANNOTATION_SIGNATURE_SUBJECT = "org.tebako.signature.subject"
      ANNOTATION_BLKSUM_SUBJECT = "org.tebako.blksum.subject"
      ANNOTATION_SBOM_SUBJECT = "org.tebako.sbom.subject"
      ANNOTATION_PROVENANCE_SUBJECT = "org.tebako.provenance.subject"
      ANNOTATION_VEX_SUBJECT = "org.tebako.vex.subject"

      # (annotation attribute, the wire key) in the Rust renderer's order.
      ANNOTATION_FIELDS = [
        [:title, ANNOTATION_TITLE],
        [:name, ANNOTATION_NAME],
        [:version, ANNOTATION_VERSION],
        [:kind, ANNOTATION_KIND],
        [:triplet, ANNOTATION_TRIPLET],
        [:entrypoints, ANNOTATION_ENTRYPOINTS],
        [:runtime_requirement, ANNOTATION_RUNTIME_REQUIREMENT],
        [:runtime_shard, ANNOTATION_RUNTIME_SHARD],
        [:signature_keyid, ANNOTATION_SIGNATURE_KEYID],
        [:signature_subject, ANNOTATION_SIGNATURE_SUBJECT],
        [:blksum_subject, ANNOTATION_BLKSUM_SUBJECT],
        [:sbom_subject, ANNOTATION_SBOM_SUBJECT],
        [:provenance_subject, ANNOTATION_PROVENANCE_SUBJECT],
        [:vex_subject, ANNOTATION_VEX_SUBJECT]
      ].freeze

      CLASSES = {
        payload: ["application/vnd.tebako.tfs.v1", "application/vnd.tebako.tfs.v1+layer"],
        runtime_bundle: ["application/vnd.tebako.runtime-bundle.v1",
                         "application/vnd.tebako.runtime-bundle.v1+tar.gz"],
        registry_index: ["application/vnd.tebako.registry.v1", "application/vnd.tebako.registry.v1+yaml"],
        signature: ["application/vnd.tebako.signature.v1", "application/vnd.tebako.signature.v1+asc"],
        blksum: ["application/vnd.tebako.blksum.v1", "application/vnd.tebako.blksum.v1+json"],
        sbom: ["application/vnd.cyclonedx+json", "application/vnd.cyclonedx+json"],
        provenance: ["application/vnd.in-toto+json", "application/vnd.in-toto+json"],
        vex: ["application/vnd.openvex+json", "application/vnd.openvex+json"]
      }.freeze

      module_function

      def sha256_hex(bytes)
        Digest::SHA256.hexdigest(bytes)
      end

      def class_spec(artifact_class)
        CLASSES.fetch(artifact_class) do
          raise OciArtifactMalformed, "OciArtifactMalformed: unknown artifact class #{artifact_class.inspect}"
        end
      end

      def artifact_type(artifact_class)
        class_spec(artifact_class)[0]
      end

      def layer_media_type(artifact_class)
        class_spec(artifact_class)[1]
      end

      # spec 38 §3 tag derivation: runtime bundle = the bundle STEM
      # verbatim; signature sibling = sha256-<signed blob hex>.asc; the
      # PQC arm's sibling = sha256-<signed blob hex>.pqc.asc.
      def runtime_bundle_tag(stem)
        stem
      end

      def signature_tag(signed_blob_hex)
        "sha256-#{signed_blob_hex}.asc"
      end

      def pqc_signature_tag(signed_blob_hex)
        "sha256-#{signed_blob_hex}.pqc.asc"
      end

      # The Rust tebako_json::escape rules, byte-for-byte.
      def json_escape(text)
        out = +""
        text.each_char do |char|
          out << case char
                 when '"' then '\\"'
                 when "\\" then "\\\\"
                 when "\b" then "\\b"
                 when "\f" then "\\f"
                 when "\n" then "\\n"
                 when "\r" then "\\r"
                 when "\t" then "\\t"
                 else
                   char.ord < 0x20 ? format("\\u%04x", char.ord) : char
                 end
        end
        out
      end

      def annotation_value(annotations, attr)
        return nil if annotations.nil?

        value = annotations[attr]
        value = annotations[attr.to_s] if value.nil?
        wire_key = ANNOTATION_FIELDS.to_h[attr]
        value = annotations[wire_key] if value.nil? && wire_key
        value&.to_s
      end

      # Render the deterministic OCI image manifest (mirrors
      # Manifest::render in the Rust model): empty config, EXACTLY ONE
      # layer, the L3-mirror annotations in fixed key order.
      def render_manifest(artifact_class, layer, annotations)
        artifact_type = artifact_type(artifact_class)
        title = annotation_value(annotations, :title)
        if title.nil? || title.empty?
          raise OciArtifactMalformed,
                "OciArtifactMalformed: the required #{ANNOTATION_TITLE} annotation is missing (the served file name)"
        end

        out = "{\"schemaVersion\":2,\"mediaType\":\"#{MANIFEST_MT}\",\"artifactType\":\"#{artifact_type}\"," \
              "\"config\":{\"mediaType\":\"#{EMPTY_CONFIG_MT}\",\"digest\":\"#{EMPTY_CONFIG_DIGEST}\",\"size\":2}," \
              "\"layers\":[{\"mediaType\":\"#{json_escape(layer[:media_type])}\"," \
              "\"digest\":\"#{json_escape(layer[:digest])}\",\"size\":#{layer[:size]}}]," \
              "\"annotations\":{\"#{ANNOTATION_TITLE}\":\"#{json_escape(title)}\""
        ANNOTATION_FIELDS.drop(1).each do |attr, key|
          value = annotation_value(annotations, attr)
          next if value.nil?

          out << ",\"#{key}\":\"#{json_escape(value)}\""
        end
        out << "}}"
        out
      end

      def parse_manifest(bytes)
        text = bytes.dup.force_encoding(Encoding::UTF_8)
        doc = JSON.parse(text)
        raise OciArtifactMalformed, "OciArtifactMalformed: invalid manifest JSON" unless doc.is_a?(Hash)

        doc
      rescue JSON::ParserError => e
        raise OciArtifactMalformed, "OciArtifactMalformed: invalid manifest JSON: #{e.message}"
      end

      def normalize_annotations(doc)
        raw = doc["annotations"]
        source = raw.is_a?(Hash) ? raw : {}
        ANNOTATION_FIELDS.each_with_object({}) do |(attr, key), out|
          value = source[key]
          out[attr] = value if value.is_a?(String)
        end
      end

      # The spec 38 §3 shape law: canonical empty config, EXACTLY ONE
      # layer, the expected class's artifactType + layer media type, and
      # the required title annotation. Returns the layer descriptor.
      def validate_shape!(doc, expect_class: nil)
        unless doc["mediaType"] == MANIFEST_MT
          raise OciArtifactMalformed,
                "OciArtifactMalformed: mediaType is #{doc["mediaType"].inspect}, not #{MANIFEST_MT}"
        end

        config = doc["config"]
        unless config.is_a?(Hash) && config["mediaType"] == EMPTY_CONFIG_MT &&
               config["digest"] == EMPTY_CONFIG_DIGEST
          raise OciArtifactMalformed,
                "OciArtifactMalformed: the config is not the canonical empty config " \
                "(#{EMPTY_CONFIG_MT} at #{EMPTY_CONFIG_DIGEST})"
        end

        layers = doc["layers"]
        unless layers.is_a?(Array) && layers.length == 1
          count = layers.is_a?(Array) ? layers.length : 0
          raise OciArtifactMalformed,
                "OciArtifactMalformed: expected exactly one layer (the file's raw bytes), found #{count}"
        end

        artifact_type = doc["artifactType"]
        klass = CLASSES.find { |_, (at, _)| at == artifact_type }&.first
        raise OciArtifactMalformed, "OciArtifactMalformed: foreign artifactType '#{artifact_type}'" unless klass

        if expect_class && expect_class != klass
          raise OciArtifactMalformed,
                "OciArtifactMalformed: expected a #{artifact_type(expect_class)} artifact, the registry served " \
                "#{artifact_type}"
        end

        layer = layers[0]
        unless layer.is_a?(Hash) && layer["mediaType"] == layer_media_type(klass) &&
               layer["digest"].is_a?(String) && layer["size"].is_a?(Integer)
          raise OciArtifactMalformed,
                "OciArtifactMalformed: the layer media type is #{layer["mediaType"].inspect if layer.is_a?(Hash)}, " \
                "not #{layer_media_type(klass)}"
        end

        annotations = normalize_annotations(doc)
        if annotations[:title].nil? || annotations[:title].empty?
          raise OciArtifactMalformed,
                "OciArtifactMalformed: the required #{ANNOTATION_TITLE} annotation is missing (the served file name)"
        end

        { class: klass, layer: { media_type: layer["mediaType"], digest: layer["digest"], size: layer["size"] },
          annotations: annotations }
      end
    end
  end
end

# rubocop:enable Metrics/MethodLength, Metrics/AbcSize, Metrics/CyclomaticComplexity, Metrics/PerceivedComplexity
