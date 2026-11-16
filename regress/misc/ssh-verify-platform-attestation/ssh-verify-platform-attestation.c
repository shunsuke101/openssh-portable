/*
usage 
AuthorizedPrincipalsCommand ssh-verify-platform-attestation %u %t %k
AuthorizedPrincipalsCommandUser ubuntu
TrustedUserCAKeys /local/etc/ca.pub

serverに事前にProvisionされててほしいもの、ca.key.pub,certificate_ak.pub,

ssh-verify-platform-attestationの処理
1.証明書全体の取得と、user certificateをdecodeする。
2.extension fieldの値を取得し、そのあたいをtpmの構造体に格納する。
3.attestaion public keyによって署名を検証し、初回のpcrの値を信用し、RIMとする
4.この検証が成功したときに、principal 名を出力し、exit(0)で終了する。この検証が失敗した時に、error logを出力してexit(1)で終了する。
どこでも動くように、.sshに設定すればいいようにしたい。
*/
#include "includes.h"

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>

#ifdef WITH_OPENSSL
#include "openbsd-compat/openssl-compat.h"
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#endif

#include <stdint.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <paths.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <limits.h>
#include <locale.h>
#include <time.h>
#include <stdbool.h>

#include "xmalloc.h"
#include "sshkey.h"
#include "authfile.h"
#include "sshbuf.h"
#include "pathnames.h"
#include "log.h"
#include "misc.h"
#include "match.h"
#include "hostfile.h"
#include "dns.h"
#include "ssh.h"
#include "ssh2.h"
#include "ssherr.h"
#include "atomicio.h"
#include "krl.h"
#include "digest.h"
#include "utf8.h"
#include "authfd.h"
#include "sshsig.h"
#include "ssh-sk.h"
#include "sk-api.h" /* XXX for SSH_SK_USER_PRESENCE_REQD; remove */
#include "cipher.h"

/*tpm2-tools headerfile add*/
#include "files.h"                          
#include "log.h"                                                 
#include "tpm2_alg_util.h"                                  
#include "tpm2_convert.h"                                
#include "tpm2_openssl.h"                                        
#include "tpm2_tool_output.h"                                     
#include "tpm2_eventlog.h"
#include "tpm2_util.h"                                       

/*tss2 headerfile add*/
#include <tss2/tss2_common.h>
#include <tss2/tss2_mu.h>

/* argv0 */
extern char *__progname;

/*TPM structure*/
typedef struct tpm2_verifysig_ctx tpm2_verifysig_ctx;
struct tpm2_verifysig_ctx {
    TPMI_ALG_HASH halg;
    TPM2B_DIGEST msg_hash;
    TPM2B_DIGEST pcr_digest;
    TPMS_ATTEST attest;
    TPM2B_DATA extra_data;
    TPM2B_MAX_BUFFER signature;
    tpm2_convert_pcrs_output_fmt pcrs_format;
};

static tpm2_verifysig_ctx ctx = {
    .halg       = TPM2_ALG_SHA256,
    .msg_hash   = TPM2B_TYPE_INIT(TPM2B_DIGEST, buffer),
    .pcr_digest   = TPM2B_TYPE_INIT(TPM2B_DIGEST, buffer),
    .pcrs_format = pcrs_output_format_serialized,
};

#define N_PADDING 3
static const int rsaPadding[N_PADDING] = {
    -1,                  
    RSA_PKCS1_PADDING,
    RSA_PKCS1_PSS_PADDING
};

/*certificateの拡張フィールドの名前（ssh-keygen -O extension:名前=値 で入れたもの）*/
#define EXT_QUOTE_MSG	"quote_msg.b64"
#define EXT_QUOTE_SIG	"quote_sig.b64"
#define EXT_NONCE_BIN	"nonce_bin.b64"
#define EXT_QUOTE_PCRS	"quote_pcrs.b64"


/*
tpm2_checkquote.c内の内部関数、message_from_fileを参考に、fileから、データを取得したくないので、
fileから取得する部分を変えて、certificateから取得したデータをそのまま構造体に代入できるようにする
*/
static tool_rc message_from_cert(unsigned char *msg_cert,unsigned long size) 
{
    	tool_rc return_value = tool_rc_general_error;
    	TPM2B_ATTEST *msg = (TPM2B_ATTEST *)calloc(1, sizeof(TPM2B_ATTEST) + size);
    	if (!msg) {
        	goto err;
   	}

    	msg->size = size;
    	memcpy(msg->attestationData,msg_cert,size);
    	if (!(size)) {
        	goto err;
    	}
	tool_rc tmp_rc = files_tpm2b_attest_to_tpms_attest(msg,&ctx.attest);
    	if (tmp_rc != tool_rc_success) {
        	return_value = tmp_rc;
        	goto err;
   	 }

    	bool res = tpm2_openssl_hash_compute_data(ctx.halg,msg->attestationData, msg->size,&ctx.msg_hash);
    	if (!res) {
        	goto err;
    	}
    	return_value = tool_rc_success;

	err:
    		free(msg);
    		return return_value;
}

/*
この関数は、tpm2-tools/lib/tpm2_convert.cのtpm2_convert_sig_load_plain()関数から、tpm2-tools/lib/file.cのtpm2_load_sig_slint()を見て、pathを使わない設計で、fread()でファイルのデータを取得しているのだが、これをやめて、certificateから来た、dataをtpm2のstructureに合わせたい。
*/
static tool_rc signature_from_cert(unsigned char *sig_cert,unsigned long size)
{
    	/*
     	* TSS signature need be read and converted to plain
     	*
     	* So load it up into the TPMT Structure
     	*/
	TPMI_ALG_HASH expected_halg = TPM2_ALG_ERROR;
    	TPMT_SIGNATURE tmp = { 0 };
	size_t offset = 0;
    	UINT8 *buffer;
	UINT16 size_u16=(UINT16)size;
       
        TSS2_RC rc = Tss2_MU_TPMT_SIGNATURE_Unmarshal(sig_cert,size_u16, &offset, &tmp); 
     
	if (rc != TSS2_RC_SUCCESS) {
        	/* plain signatures are just used as is */
        	expected_halg = TPM2_ALG_NULL;

        	ctx.signature.size = sizeof(ctx.signature.buffer);
        	/*return files_load_bytes_from_path(path, ctx.signature->buffer, &ctx.signature->size);*/
    	}
    	expected_halg = tmp.signature.any.hashAlg;

    	/* Then convert it to plain, but into a buffer */

    	buffer = tpm2_convert_sig(&(size_u16), &tmp);
    	if (buffer == NULL) {
        	return tool_rc_general_error;
    	}

    	if (size_u16 > sizeof(ctx.signature.buffer)) {
        	free(buffer);
        	return tool_rc_general_error;
    	}

   	ctx.signature.size = size_u16;
    	memcpy(ctx.signature.buffer, buffer, size_u16);
    	free(buffer);

    	return tool_rc_success;
}

/*
この関数は、tpm2-tools/lib/tpm2_convert.cのtpm2_util_bin_form_hex_or_file()関数から、pathを使わない設計で、fread()でファイルのデータを取得しているのだが、これをやめて、certificateから来た、dataをtpm2のstructureに合わせたい。
*/ 
static tool_rc nonce_from_cert(unsigned char *nonce_cert,unsigned long size)
{
	if (size > sizeof(ctx.extra_data.buffer))
		return tool_rc_general_error;
	memcpy(ctx.extra_data.buffer,nonce_cert,size);
	ctx.extra_data.size=(UINT16)size;
	return tool_rc_success;
}

/*
この関数はcertificateからpcrをconcatenateした値をとしだして、それのhash値を取る、これをpcrDigestとして、TPMの構造体に代入する。
*/ 
static tool_rc pcrs_from_cert(unsigned char *pcr_cert,unsigned long size)
{
	tool_rc return_value=tool_rc_general_error;
	TPM2B_DIGEST *pcr=(TPM2B_DIGEST *)calloc(1,sizeof(TPM2B_DIGEST)+size);
	if(!pcr){
		goto err;
	}	
	pcr->size=size;
	memcpy(pcr->buffer,pcr_cert,size);
	if(!(size)){
		goto err;
	}
	bool res=tpm2_openssl_hash_compute_data(ctx.halg,pcr->buffer,pcr->size,&ctx.pcr_digest);
	if(!res){
		goto err;
	}
	
	return tool_rc_success;

	err:
		free(pcr);
		return return_value;

}

static bool verify()
{
	bool result = false;
    	EVP_PKEY_CTX *pkey_ctx = NULL;
    	int rc;
	FILE *pcr_fp;

    	EVP_PKEY *pkey = NULL;
    	bool ret = tpm2_public_load_pkey("/home/lab-student/.ssh/certificate_ak.pub", &pkey);
    	if (!ret) {
        	return false;
    	}

    	for (int i = 0; i < N_PADDING; i++) {
        	pkey_ctx = EVP_PKEY_CTX_new(pkey, NULL);
        	if (!pkey_ctx) {
		    	error("EVP_PKEY_CTX_new failed");	
            		goto err;
        	}

        	const EVP_MD *md = tpm2_openssl_md_from_tpmhalg(ctx.halg);
        	if (!md) {
			error("Algorithm not support %X",ctx.halg);
            		goto err;
        	}

        	rc = EVP_PKEY_verify_init(pkey_ctx);
        	if (!rc) {
			error("EVP_PKEY_verify_init faid");
            		goto err;
        	}

        	rc = EVP_PKEY_CTX_set_signature_md(pkey_ctx, md);
        	if (!rc) {
			error("EVP_PKEY_CTX_set_signature_md faided");
            		goto err;
       	 	}

        	if (rsaPadding[i] != -1) {
            		rc = EVP_PKEY_CTX_set_rsa_padding(pkey_ctx, rsaPadding[i]);
            		if (rc < 0) {
				error("EVP_PKEY_CTX_set_rsa_padding");
                		goto err;
            		}
        	}

        	rc = EVP_PKEY_verify(pkey_ctx, ctx.signature.buffer, ctx.signature.size, ctx.msg_hash.buffer,  ctx.msg_hash.size);
        	if (rc == 1) {
            		break;
        	} else {
            		EVP_PKEY_CTX_free(pkey_ctx);
            		pkey_ctx = NULL;
       	 	}
 	}

    	if (rc != 1) {
		error("Error validating signed message with public key provided");
		goto err;
	}

    	/* nonce*/
    	if (ctx.attest.extraData.size != ctx.extra_data.size ||
            memcmp(ctx.attest.extraData.buffer, ctx.extra_data.buffer, ctx.extra_data.size) != 0) {
        	error("Error validating nonce from quote");
		goto err;
    	}
    	/* magic*/
    	if (ctx.attest.magic != TPM2_GENERATED_VALUE) {
		error("Bad magic gpt");        	
		return false;
    	}

	/*quoteのpcrDigestと、certificateのpcrから計算したdigestを比べる*/
	if (!tpm2_util_verify_digests(&ctx.attest.attested.quote.pcrDigest, &ctx.pcr_digest)) {
		error("Error validating PCR composite against signed message");
		goto err;
	}

	/*Golden Masurement and pcrDigest compare*/
	if((pcr_fp=fopen("/home/lab-student/.ssh/Golden_Measurement","rb"))!=NULL){
		//logit("TOFU 2 time verify start\n");
		TPM2B_DIGEST golden_measure=TPM2B_TYPE_INIT(TPM2B_DIGEST,buffer);
		fseek(pcr_fp,0,SEEK_END);
		long file_size=ftell(pcr_fp);
		fseek(pcr_fp,0,SEEK_SET);
		golden_measure.size=(UINT16)file_size;
		fread(golden_measure.buffer,1,golden_measure.size,pcr_fp);
		if(golden_measure.size != ctx.pcr_digest.size){
			error("FATAL ERROR: PCR values failed to match Golden Measurement size\n");        	
			return false;
		}

		for(int i=0;i<golden_measure.size;i++){
			if(golden_measure.buffer[i]!=ctx.pcr_digest.buffer[i]){	
				error("FATAL ERROR: PCR value failed to compare Golden Measurement\n");
				return false;
			}
		}
		fclose(pcr_fp);
	}else{	
		pcr_fp=fopen("/home/lab-student/.ssh/Golden_Measurement","wb");
		//logit("TOFU 1 time Golden measurement register");
		fwrite(ctx.pcr_digest.buffer,1,ctx.pcr_digest.size,pcr_fp);
		fclose(pcr_fp);
	}

    	result = true;

	err:
    		EVP_PKEY_free(pkey);
    		EVP_PKEY_CTX_free(pkey_ctx);
    		return result;
}

/*
sshdが渡す%t（鍵の種類）と%k（base64のcertificate）から、certificateを読む。
*/
static struct sshkey *parse_cert(const char *keytype, const char *certbase64)
{
	struct sshkey *key;
	char *line, *cp;
	int r;

	xasprintf(&line, "%s %s", keytype, certbase64);
	cp = line;
	if ((key = sshkey_new(KEY_UNSPEC)) == NULL)
		fatal_f("sshkey_new failed");
	if ((r = sshkey_read(key, &cp)) != 0) {
		error_r(r, "Error decoding certificate");
		goto fail;
	}
	if (!sshkey_is_cert(key)) {
		error("Not a certificate");
		goto fail;
	}
	free(line);
	return key;

	fail:
		free(line);
		sshkey_free(key);
		return NULL;
}

/*certificateの拡張フィールドからnameの値を探し、base64を復号して返す。*/
static struct sshbuf *get_cert_extension(const struct sshkey *key, const char *name)
{
	struct sshbuf *exts = NULL, *data = NULL, *decoded = NULL;
	char *ext_name = NULL, *value = NULL;
	int r, found = 0;

	if ((exts = sshbuf_fromb(key->cert->extensions)) == NULL)
		fatal_f("sshbuf_fromb failed");
	while (sshbuf_len(exts) != 0) {
		free(ext_name);
		ext_name = NULL;
		sshbuf_free(data);
		data = NULL;
		if ((r = sshbuf_get_cstring(exts, &ext_name, NULL)) != 0 ||
		    (r = sshbuf_froms(exts, &data)) != 0) {
			error_r(r, "Unable to parse certificate extensions");
			goto out;
		}
		if (strcmp(ext_name, name) != 0)
			continue;
		found = 1;
		if ((r = sshbuf_get_cstring(data, &value, NULL)) != 0) {
			error_r(r, "Unable to parse extension \"%s\"", name);
			goto out;
		}
		if ((decoded = sshbuf_new()) == NULL)
			fatal_f("sshbuf_new failed");
		if ((r = sshbuf_b64tod(decoded, value)) != 0) {
			error_r(r, "Error decoding extension \"%s\"", name);
			sshbuf_free(decoded);
			decoded = NULL;
		}
		break;
	}
	if (!found)
		error("Extension \"%s\" not found", name);

	out:
		free(ext_name);
		free(value);
		sshbuf_free(data);
		sshbuf_free(exts);
		return decoded;
}

int main(int argc,char *argv[])
{
	char *username,*keytype,*certbase64;
	struct sshkey *key=NULL;
	struct sshbuf *msg=NULL,*sig=NULL,*nonce=NULL,*pcrs=NULL;
	u_int i;

	/* Ensure that fds 0, 1 and 2 are open or directed to /dev/null */
	sanitise_stdfd();
	__progname = ssh_get_progname(argv[0]);
	/*sshdはcommandのstderrを捨てるので、logはsyslogに出す（最後の引数を1にするとstderrに出る）*/
	log_init(__progname, SYSLOG_LEVEL_INFO, SYSLOG_FACILITY_AUTH, 0);

	/*引数は %u %t %k*/
	if (argc != 4) {
		fprintf(stderr, "usage: %s username keytype certificate\n", __progname);
		error("Wrong number of program arguments");
		exit(1);
	}
	username=argv[1];
	keytype=argv[2];
	certbase64=argv[3];

	/*証明書全体を取得し、user certificateをdecodeする*/
	if ((key = parse_cert(keytype, certbase64)) == NULL)
		exit(1);

	/*拡張フィールドを取得、quote.msgとquote.sig、nonce.bin、quote.pcrsを取得する*/
	if ((msg = get_cert_extension(key, EXT_QUOTE_MSG)) == NULL ||
	    (sig = get_cert_extension(key, EXT_QUOTE_SIG)) == NULL ||
	    (nonce = get_cert_extension(key, EXT_NONCE_BIN)) == NULL ||
	    (pcrs = get_cert_extension(key, EXT_QUOTE_PCRS)) == NULL)
		exit(1);

	/*拡張フィールドから取得したデータをtpmの構造体に代入する*/
	if (message_from_cert(sshbuf_mutable_ptr(msg), sshbuf_len(msg)) != tool_rc_success) {
		error("Invalid %s", EXT_QUOTE_MSG);
		exit(1);
	}
	if (signature_from_cert(sshbuf_mutable_ptr(sig), sshbuf_len(sig)) != tool_rc_success) {
		error("Invalid %s", EXT_QUOTE_SIG);
		exit(1);
	}
	if (nonce_from_cert(sshbuf_mutable_ptr(nonce), sshbuf_len(nonce)) != tool_rc_success) {
		error("Invalid %s", EXT_NONCE_BIN);
		exit(1);
	}
	if (pcrs_from_cert(sshbuf_mutable_ptr(pcrs), sshbuf_len(pcrs)) != tool_rc_success) {
		error("Invalid %s", EXT_QUOTE_PCRS);
		exit(1);
	}

	/*verify関数を動かす 署名とattestation public keyの署名を検証する*/
	if (!verify()) {
		error("Error verifying attestation for %s", username);
		exit(1);
	}

	/*ユーザー名の認可、成功exit(0)、失敗exit(1)*/
	for (i = 0; i < key->cert->nprincipals; i++) {
		if (strcmp(key->cert->principals[i], username) == 0) {
			logit("Successfully verified attestation for %s", username);
			printf("%s\n", username);
			exit(0);
		}
	}
	error("Username not in certificate principals");
	exit(1);
}
