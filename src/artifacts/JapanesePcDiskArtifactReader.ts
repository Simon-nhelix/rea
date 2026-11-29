import type { RegionDecodeFailure } from "../domain/firmware/regionDecoder.js";
import {
  createJapanesePcDiskDecoder,
  JAPANESE_PC_DISK_MAX_IMAGE_BYTES,
  type JapanesePcDisk,
} from "../domain/japanesePcDisk.js";
import type { StableRegularFileDescriptor } from "../filesystem/RegularFile.js";
import {
  artifactFixedLimitFailure,
  type ArtifactReaderFailure,
} from "../resources/index.js";
import {
  DecodedRegionArtifactReader,
  type RegionDecoding,
} from "./DecodedRegionArtifactReader.js";

const japanesePcDiskLimitFailure = (
  failure: RegionDecodeFailure,
): ArtifactReaderFailure | undefined =>
  failure.ceiling === "image-bytes"
    ? artifactFixedLimitFailure(
        {
          name: "The Japanese PC disk image byte ceiling",
          kind: "input",
          limit: JAPANESE_PC_DISK_MAX_IMAGE_BYTES,
          unit: "bytes",
        },
        failure.message,
        "file-size",
      )
    : undefined;

const japanesePcDiskRegions = (): RegionDecoding<JapanesePcDisk> => ({
  label: "Japanese PC disk image",
  keyPrefix: "japanese-pc-disk",
  createDecoder: (fileBytes) => createJapanesePcDiskDecoder(fileBytes),
  limitFailure: japanesePcDiskLimitFailure,
  describe: (disk) => ({
    metadata: disk.metadata,
    regions: disk.regions.map((region) => ({
      path: region.path,
      byteOffset: region.fileOffset,
      formatMetadata: region.metadata,
      bytes: region.bytes,
    })),
    coverage: {
      status: disk.complete ? "complete" : "unknown",
      limitations: [...disk.limitations],
    },
  }),
});

/**
 * Inventory a PC-98, PC-88, X68000 or FM Towns disk image: the linear disk,
 * its boot sector, PC-98 hard disk partitions and the files of each FAT
 * volume, or each stored track when the sectors are not uniform.
 */
export class JapanesePcDiskArtifactReader extends DecodedRegionArtifactReader<JapanesePcDisk> {
  constructor(path: string, admitted?: StableRegularFileDescriptor) {
    super(path, "japanese-pc-disk", japanesePcDiskRegions(), admitted);
  }
}
