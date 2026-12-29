# frozen_string_literal: true

# Copyright (c) 2026 [Ribose Inc](https://www.ribose.com).
# All rights reserved.
# This file is a part of tamatebako

module TebakoRelease
  module Oci
    # Every OCI failure is a named error (spec 38 §9); each message
    # carries its spec name so a CI log names the refusal verbatim.
    class Error < TebakoRelease::Error; end

    class Invalid < Error; end
    class OciInsecureTransport < Error; end
    class OciLoopbackSchemeInvalid < Error; end
    class DockerConfigMalformed < Error; end
    class DockerCredentialHelperUnsupported < Error; end
    class OciManifestNotFound < Error; end
    class OciBlobUnknown < Error; end
    class OciArtifactMalformed < Error; end
    class OciTokenChallengeInvalid < Error; end
    class OciCrossHostAuthRefused < Error; end
    class CredentialRequired < Error; end
    class OciTagConflict < Error; end
    class Sha256Mismatch < Error; end
    class TransportError < Error; end
  end
end
