/* seal_util.c - SEAL (Software Efficient Algorithm) encryption utility
 * Based on code from "Applied Cryptography" by Bruce Schneier
 * Converted to Windows CLI utility with file encryption/decryption support
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>

#undef SEAL_DEBUG

#define ALG_OK 0
#define ALG_NOTOK 1

#define SEAL_BLOCK_SIZE 1024  /* SEAL generates 1024 bytes per call (4 * 256 words) */
#define KEY_SIZE 20           /* 160-bit key for SHA-1 */

struct SealKey {
	unsigned long t[520]; /* 512 rounded up to a multiple of 5 + 5*/
	unsigned long s[265]; /* 256 rounded up to a multiple of 5 + 5*/
	unsigned long r[20];  /* 16 rounded up to multiple of 5 */
};

#define ROT2(x) (((x) >> 2) | ((x) << 30))
#define ROT9(x) (((x) >> 9) | ((x) << 23))
#define ROT8(x) (((x) >> 8) | ((x) << 24))
#define ROT16(x) (((x) >> 16) | ((x) << 16))
#define ROT24(x) (((x) >> 24) | ((x) << 8))
#define ROT27(x) (((x) >> 27) | ((x) << 5))

#define WORD(cp)  ((cp[0] << 24)|(cp[1] << 16)|(cp[2] << 8)|(cp[3]))

#define F1(x, y, z) (((x) & (y)) | ((~(x)) & (z)))
#define F2(x, y, z) ((x)^(y)^(z))
#define F3(x, y, z) (((x) & (y)) | ((x) & (z)) | ((y) & (z)))
#define F4(x, y, z) ((x)^(y)^(z))

/* SHA-1 based hash function used by SEAL */
int g(unsigned char *in, int i, unsigned long *h)
{
	unsigned long h0;
	unsigned long h1;
	unsigned long h2;
	unsigned long h3;
	unsigned long h4;
	unsigned long a;
	unsigned long b;
	unsigned long c;
	unsigned long d;
	unsigned long e;
	unsigned char *kp;
	unsigned long w[80];
	unsigned long temp;

	kp = in;
	h0 = WORD(kp); kp += 4;
	h1 = WORD(kp); kp += 4;
	h2 = WORD(kp); kp += 4;
	h3 = WORD(kp); kp += 4;
	h4 = WORD(kp); kp += 4;

	w[0] = i;
	for (i=1;i<16;i++)
		w[i] = 0;
	for (i=16;i<80;i++)
		w[i] = w[i-3]^w[i-8]^w[i-14]^w[i-16];

	a = h0;
	b = h1;
	c = h2;
	d = h3;
	e = h4;

	for (i=0;i<20;i++)
	{
		temp = ROT27(a) + F1(b, c, d) + e + w[i] + 0x5a827999;
		e = d;
		d = c;
		c = ROT2(b);
		b = a;
		a = temp;
	}
	for (i=20;i<40;i++)
	{
		temp = ROT27(a) + F2(b, c, d) + e + w[i] + 0x6ed9eba1;
		e = d;
		d = c;
		c = ROT2(b);
		b = a;
		a = temp;
	}
	for (i=40;i<60;i++)
	{
		temp = ROT27(a) + F3(b, c, d) + e + w[i] + 0x8f1bbcdc;
		e = d;
		d = c;
		c = ROT2(b);
		b = a;
		a = temp;
	}
	for (i=60;i<80;i++)
	{
		temp = ROT27(a) + F4(b, c, d) + e + w[i] + 0xca62c1d6;
		e = d;
		d = c;
		c = ROT2(b);
		b = a;
		a = temp;
	}
	h[0] = h0+a;
	h[1] = h1+b;
	h[2] = h2+c;
	h[3] = h3+d;
	h[4] = h4+e;

	return (ALG_OK);
}	

unsigned long gamma(unsigned char *a, int i)
{
	unsigned long h[5];

	(void) g(a, i/5, h);
	return h[i % 5];
}
	
/* Initialize SEAL key structure from a 160-bit key */
int seal_init(unsigned char *key, struct SealKey **ks)
{
	struct SealKey *result;
	int i;
	unsigned long h[5];

	result = (struct SealKey *) calloc(1, sizeof(*result));
	if (result == (struct SealKey *) 0)
		return (ALG_NOTOK);

	for (i=0;i<510;i+=5)
		g(key, i/5, &(result->t[i]));
	/* horrible special case for the end */
	g(key, 510/5, h);
	for (i=510;i<512;i++)
		result->t[i] = h[i-510];
	/* 0x1000 mod 5 is +1, so have horrible special case for the start */
	g(key, (-1+0x1000)/5, h);
	for (i=0;i<4;i++)
		result->s[i] = h[i+1];
	for (i=4;i<254;i+=5)
		g(key, (i+0x1000)/5, &(result->s[i]));
	/* horrible special case for the end */
	g(key, (254+0x1000)/5, h);
	for (i=254;i<256;i++)
		result->s[i] = h[i-254];
	/* 0x2000 mod 5 is +2, so have horrible special case at the start */
	g(key, (-2+0x2000)/5, h);
	for (i=0;i<3;i++)
		result->r[i] = h[i+2];
	for (i=3;i<13;i+=5)
		g(key, (i+0x2000)/5, &(result->r[i]));
	/* horrible special case for the end */
	g(key, (13+0x2000)/5, h);
	for (i=13;i<16;i++)
		result->r[i] = h[i-13];
#ifdef SEAL_DEBUG
	printf("T:\n");
	for (i=0;i<8;i++)
		printf("%08x ", result->t[i]);
	printf("\n");
	for (i=0;i<8;i++)
		printf("%08x ", result->t[i+8]);
	printf("\n");
	printf("...\n");
	for (i=0;i<8;i++)
		printf("%08x ", result->t[i+504]);
	printf("\n");
	printf("S:\n");
	for (i=0;i<8;i++)
		printf("%08x ", result->s[i]);
	printf("\n");
	for (i=0;i<8;i++)
		printf("%08x ", result->s[i+8]);
	printf("\n");
	printf("...\n");
	for (i=0;i<8;i++)
		printf("%08x ", result->s[i+248]);
	printf("\n");
	printf("R:\n");
	for (i=0;i<8;i++)
		printf("%08x ", result->r[i]);
	printf("\n");
	for (i=0;i<8;i++)
		printf("%08x ", result->r[i+8]);
	printf("\n");
#endif /* SEAL_DEBUG */
	*ks = result;
	return (ALG_OK);
}

/* Generate SEAL keystream block (1024 bytes) */
int seal(struct SealKey *key, unsigned long in, unsigned long *out)
{
	int i;
	int j;
	int l;
	unsigned long a;
	unsigned long b;
	unsigned long c;
	unsigned long d;
	unsigned short p;
	unsigned short q;
	unsigned long n1;
	unsigned long n2;
	unsigned long n3;
	unsigned long n4;
	unsigned long *wp;

	wp = out;

	for (l=0;l<4;l++)
	{
		a = in ^ key->r[4*l];
		b = ROT8(in) ^ key->r[4*l+1];
		c = ROT16(in) ^ key->r[4*l+2];
		d = ROT24(in) ^ key->r[4*l+3];
	
		for (j=0;j<2;j++)
		{
			p = a & 0x7fc;
			b += key->t[p/4];
			a = ROT9(a);
	
			p = b & 0x7fc;
			c += key->t[p/4];
			b = ROT9(b);
	
			p = c & 0x7fc;
			d += key->t[p/4];
			c = ROT9(c);
	
			p = d & 0x7fc;
			a += key->t[p/4];
			d = ROT9(d);
	
		}
		n1 = d;
		n2 = b;
		n3 = a;
		n4 = c;
	
		p = a & 0x7fc;
		b += key->t[p/4];
		a = ROT9(a);
	
		p = b & 0x7fc;
		c += key->t[p/4];
		b = ROT9(b);
	
		p = c & 0x7fc;
		d += key->t[p/4];
		c = ROT9(c);
	
		p = d & 0x7fc;
		a += key->t[p/4];
		d = ROT9(d);
		
		for (i=0;i<64;i++)
		{
			p = a & 0x7fc;
			b += key->t[p/4];
			a = ROT9(a);
			b ^= a;
	
			q = b & 0x7fc;
			c ^= key->t[q/4];
			b = ROT9(b);
			c += b;
	
			p = (p+c) & 0x7fc;
			d += key->t[p/4];
			c = ROT9(c);
			d ^= c;
	
			q = (q+d) & 0x7fc;
			a ^= key->t[q/4];
			d = ROT9(d);
			a += d;
	
			p = (p+a) & 0x7fc;
			b ^= key->t[p/4];
			a = ROT9(a);
	
			q = (q+b) & 0x7fc;
			c += key->t[q/4];
			b = ROT9(b);
	
			p = (p+c) & 0x7fc;
			d ^= key->t[p/4];
			c = ROT9(c);
	
			q = (q+d) & 0x7fc;
			a += key->t[q/4];
			d = ROT9(d);
	
			*wp = b + key->s[4*i];
			wp++;
			*wp = c ^ key->s[4*i+1];
			wp++;
			*wp = d + key->s[4*i+2];
			wp++;
			*wp = a ^ key->s[4*i+3];
			wp++;
	
			if (i & 1)
			{
				a += n3;
				c += n4;
			}
			else
			{
				a += n1;
				c += n2;
			}
				
		}
	}
	return (ALG_OK);
}

/* Derive 160-bit key from passphrase using simple key derivation */
void derive_key(const char *passphrase, unsigned char *key)
{
	int i;
	int len = strlen(passphrase);
	
	/* Simple key derivation: XOR each byte, with rotation */
	for (i = 0; i < 20; i++) {
		int j;
		key[i] = 0;
		for (j = 0; j < len; j++) {
			key[i] ^= passphrase[(i + j) % len];
		}
		/* Add some mixing */
		key[i] ^= (i * 0x9E3779B9) & 0xFF;
	}
	
	/* Additional passphrase-based mixing */
	for (i = 0; i < 20; i++) {
		key[i] ^= passphrase[i % len];
		key[i] = (key[i] << 1) | (key[i] >> 7);
	}
}

/* Encrypt or decrypt file using SEAL stream cipher */
int process_file(const char *input_file, const char *output_file, const char *passphrase, int mode)
{
	FILE *in_fp, *out_fp;
	unsigned char key[KEY_SIZE];
	struct SealKey *ks;
	unsigned char buffer[SEAL_BLOCK_SIZE];
	unsigned char keystream[SEAL_BLOCK_SIZE];
	unsigned long counter = 0;
	size_t bytes_read;
	int i;
	int result = ALG_OK;

	/* Derive key from passphrase */
	derive_key(passphrase, key);

	/* Initialize SEAL */
	if (seal_init(key, &ks) != ALG_OK) {
		fprintf(stderr, "Error: Failed to initialize SEAL\n");
		return ALG_NOTOK;
	}

	/* Open files */
	in_fp = fopen(input_file, "rb");
	if (in_fp == NULL) {
		fprintf(stderr, "Error: Cannot open input file '%s': %s\n", input_file, strerror(errno));
		free(ks);
		return ALG_NOTOK;
	}

	out_fp = fopen(output_file, "wb");
	if (out_fp == NULL) {
		fprintf(stderr, "Error: Cannot create output file '%s': %s\n", output_file, strerror(errno));
		fclose(in_fp);
		free(ks);
		return ALG_NOTOK;
	}

	printf("%s file: %s -> %s\n", 
		mode ? "Decrypting" : "Encrypting", input_file, output_file);

	/* Process file in blocks */
	while ((bytes_read = fread(buffer, 1, SEAL_BLOCK_SIZE, in_fp)) > 0) {
		unsigned long keystream_words[1024]; /* SEAL generates 1024 words per call */
		
		/* Generate keystream */
		seal(ks, counter, keystream_words);
		
		/* Convert words to bytes (big-endian) - use first 256 words (1024 bytes) */
		for (i = 0; i < 256 && i * 4 < SEAL_BLOCK_SIZE; i++) {
			keystream[i*4]   = (keystream_words[i] >> 24) & 0xFF;
			keystream[i*4+1] = (keystream_words[i] >> 16) & 0xFF;
			keystream[i*4+2] = (keystream_words[i] >> 8) & 0xFF;
			keystream[i*4+3] = keystream_words[i] & 0xFF;
		}
		
		/* XOR plaintext/ciphertext with keystream (both encrypt and decrypt) */
		for (i = 0; i < (int)bytes_read; i++) {
			buffer[i] ^= keystream[i];
		}
		
		/* Write processed data */
		if (fwrite(buffer, 1, bytes_read, out_fp) != bytes_read) {
			fprintf(stderr, "Error: Write failed: %s\n", strerror(errno));
			result = ALG_NOTOK;
			break;
		}
		
		counter++;
		if (counter == 0) {
			fprintf(stderr, "Warning: Counter overflow, file too large!\n");
		}
	}

	if (ferror(in_fp)) {
		fprintf(stderr, "Error: Read failed: %s\n", strerror(errno));
		result = ALG_NOTOK;
	}

	fclose(in_fp);
	fclose(out_fp);
	free(ks);

	if (result == ALG_OK) {
		printf("Operation completed successfully.\n");
	}

	return result;
}

void print_usage(const char *program_name)
{
	printf("SEAL Encryption Utility\n");
	printf("Based on code from \"Applied Cryptography\" by Bruce Schneier\n\n");
	printf("Usage: %s <mode> <input_file> <output_file> <passphrase>\n\n", program_name);
	printf("Modes:\n");
	printf("  -e, --encrypt    Encrypt a file\n");
	printf("  -d, --decrypt    Decrypt a file\n");
	printf("\n");
	printf("Examples:\n");
	printf("  %s -e plaintext.txt encrypted.bin mypassword\n", program_name);
	printf("  %s -d encrypted.bin decrypted.txt mypassword\n", program_name);
	printf("\n");
	printf("Note: SEAL is a stream cipher. Encryption and decryption use the same operation.\n");
}

int main(int argc, char *argv[])
{
	int mode = -1; /* -1 = unknown, 0 = encrypt, 1 = decrypt */

	if (argc != 5) {
		print_usage(argv[0]);
		return 1;
	}

	/* Parse mode */
	if (strcmp(argv[1], "-e") == 0 || strcmp(argv[1], "--encrypt") == 0) {
		mode = 0;
	} else if (strcmp(argv[1], "-d") == 0 || strcmp(argv[1], "--decrypt") == 0) {
		mode = 1;
	} else {
		fprintf(stderr, "Error: Invalid mode '%s'\n", argv[1]);
		print_usage(argv[0]);
		return 1;
	}

	/* Process file */
	if (process_file(argv[2], argv[3], argv[4], mode) != ALG_OK) {
		return 1;
	}

	return 0;
}

