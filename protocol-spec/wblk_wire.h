#ifndef WBLK_WIRE_H
#define WBLK_WIRE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WBLK_MAGIC_0 'W'
#define WBLK_MAGIC_1 'B'
#define WBLK_MAGIC_2 'L'
#define WBLK_MAGIC_3 'K'
#define WBLK_MAGIC_U32_LE 0x4B4C4257u

#define WBLK_PROTOCOL_VERSION       1u
#define WBLK_DEFAULT_PORT           9876u
#define WBLK_BLOCK_SIZE             4096u
#define WBLK_CHUNKS_PER_BLOCK       3u
#define WBLK_CHUNK0_SIZE            1368u
#define WBLK_CHUNK1_SIZE            1368u
#define WBLK_CHUNK2_SIZE            1360u
#define WBLK_HEADER_SIZE            24u
#define WBLK_GCM_TAG_SIZE           16u
#define WBLK_GCM_NONCE_SIZE         12u
#define WBLK_NONCE_PREFIX_SIZE      4u
#define WBLK_MAX_UDP_PAYLOAD        1408u
#define WBLK_DEFAULT_WINDOW_BLOCKS  64u
#define WBLK_MAX_WINDOW_BLOCKS      128u
#define WBLK_DEFAULT_MAX_MBPS       240u
#define WBLK_SERVER_RING_BLOCKS     256u
#define WBLK_REPLAY_WINDOW_PACKETS  256u
#define WBLK_MAX_NACK_BITMAP_BYTES  48u
#define WBLK_MAX_DRIVES             16u
#define WBLK_MAX_DRIVE_LABEL_LEN    31u

/* Message types */
#define WBLK_MSG_READ_REQ           0x01u
#define WBLK_MSG_DATA_CHUNK         0x02u
#define WBLK_MSG_WRITE_CHUNK        0x03u
#define WBLK_MSG_NACK_BITMAP        0x04u
#define WBLK_MSG_WRITE_ACK          0x05u
#define WBLK_MSG_HANDSHAKE_INIT     0x06u
#define WBLK_MSG_HANDSHAKE_RESP     0x07u
#define WBLK_MSG_FILE_REQ           0x08u
#define WBLK_MSG_FILE_RESP          0x09u

/* File mode framing */
#define WBLK_FILE_DATA_CHUNK_SIZE   1344u
#define WBLK_FILE_MAX_BATCH_CHUNKS  64u

/* Header flags */
#define WBLK_FLAG_END_OF_BLOCK      0x01u
#define WBLK_FLAG_SYNC_FLUSH        0x02u
#define WBLK_FILE_FLAG_LAST         0x01u
#define WBLK_FILE_FLAG_ACK_REQ      0x02u

/* Capability flags (HandshakeBody.capabilities / DriveCatalogEntry.flags) */
#define WBLK_CAP_READ_ONLY          0x0001u
#define WBLK_CAP_O_DIRECT_ACTIVE    0x0002u
#define WBLK_CAP_MULTI_DRIVE        0x0004u
#define WBLK_CAP_FILE_MODE          0x0008u
#define WBLK_DRIVE_FLAG_FILE_MODE   0x0004u

/* WriteAck status codes */
#define WBLK_ACK_OK                 0x00u
#define WBLK_ACK_OUT_OF_RANGE       0x01u
#define WBLK_ACK_IO_ERROR           0x02u
#define WBLK_ACK_READ_ONLY          0x03u

#pragma pack(push, 1)

/* 24-byte Little-Endian unencrypted header / AES-256-GCM AAD */
typedef struct {
    uint8_t  magic[4];
    uint8_t  msg_type;
    uint8_t  flags;
    uint16_t chunk_idx;
    uint32_t seq_id;
    uint32_t lba;
    uint64_t pkt_counter;
} wblk_header_t;

/* 72-byte Client -> Server Handshake Init */
typedef struct {
    wblk_header_t header;
    uint8_t       client_ephemeral_pk[32];
    uint8_t       client_nonce[16];
} wblk_handshake_init_t;

/* 152-byte unencrypted prefix / AAD of Server -> Client Handshake Response */
typedef struct {
    wblk_header_t header;
    uint8_t       server_ephemeral_pk[32];
    uint8_t       server_identity_pk[32];
    uint8_t       ed25519_sig[64];
} wblk_handshake_resp_prefix_t;

/* 48-byte entry inside encrypted HandshakeBody */
typedef struct {
    uint16_t drive_id;
    uint16_t flags;
    uint32_t block_size;
    uint64_t total_blocks;
    uint8_t  label_len;
    uint8_t  label[31];
} wblk_drive_catalog_entry_t;

/* 28-byte fixed header of encrypted HandshakeBody (followed by drive_count entries) */
typedef struct {
    uint16_t protocol_version;
    uint16_t max_window_blocks;
    uint32_t block_size;
    uint64_t total_blocks;
    uint16_t chunks_per_block;
    uint16_t max_chunk_payload;
    uint32_t capabilities;
    uint16_t drive_count;
    uint16_t active_drive_id;
} wblk_handshake_body_header_t;

/* 4-byte READ_REQ plaintext payload */
typedef struct {
    uint16_t block_count;
    uint16_t reserved;
} wblk_read_req_t;

/* 4-byte WRITE_ACK plaintext payload */
typedef struct {
    uint8_t status;
    uint8_t reserved[3];
} wblk_write_ack_t;

#pragma pack(pop)

#ifdef __cplusplus
}
#endif

#endif /* WBLK_WIRE_H */
