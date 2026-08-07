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

/* Hash algorithm to use for fingerprints. */
static int fingerprint_hash = SSH_FP_HASH_DEFAULT;

static char *key_type_name = NULL;
/* argv0 */
extern char *__progname;

static char hostname[NI_MAXHOST];

/* The identity file name, given on the command line or entered by the user. */
static char identity_file[PATH_MAX];
static int have_identity = 0;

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

/*tpm2_checkquote.c内の内部関数、message_from_fileを参考に、fileから、データを取得したくないので、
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
    	bool ret = tpm2_public_load_pkey("/home/ubuntu/.ssh/certificate_ak.pub", &pkey);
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

	/*Golden Masurement and pcrDigest compare*/
	if((pcr_fp=fopen("/home/ubuntu/.ssh/Golden_Measurement","rb"))!=NULL){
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
		pcr_fp=fopen("/home/ubuntu/.ssh/Golden_Measurement","wb");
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


static void ask_filename(struct passwd *pw, const char *prompt)
{
	char buf[1024];
	char *name = NULL;

	if (key_type_name == NULL)
		name = _PATH_SSH_CLIENT_ID_ED25519;
	else {
		switch (sshkey_type_from_shortname(key_type_name)) {
#ifdef OPENSSL_HAS_ECC
		case KEY_ECDSA_CERT:
		case KEY_ECDSA:
			name = _PATH_SSH_CLIENT_ID_ECDSA;
			break;
		case KEY_ECDSA_SK_CERT:
		case KEY_ECDSA_SK:
			name = _PATH_SSH_CLIENT_ID_ECDSA_SK;
			break;
#endif
		case KEY_RSA_CERT:
		case KEY_RSA:
			name = _PATH_SSH_CLIENT_ID_RSA;
			break;
		case KEY_ED25519:
		case KEY_ED25519_CERT:
			name = _PATH_SSH_CLIENT_ID_ED25519;
			break;
		case KEY_ED25519_SK:
		case KEY_ED25519_SK_CERT:
			name = _PATH_SSH_CLIENT_ID_ED25519_SK;
			break;
		default:
			fatal("bad key type");
		}
	}
	snprintf(identity_file, sizeof(identity_file),"%s/%s", pw->pw_dir, name);
	//printf("%s (%s): ", prompt, identity_file);
	fflush(stdout);
	if (fgets(buf, sizeof(buf), stdin) == NULL)
		exit(1);
	buf[strcspn(buf, "\n")] = '\0';
	if (strcmp(buf, "") != 0)
		strlcpy(identity_file, buf, sizeof(identity_file));
	have_identity = 1;
}

/*ここを変えた
strcmpで判断したときに、tpm2_checkquote.c/init()の関数群を動かす設計にする
quote_msg:message_from_file(),files_tpm2b_attest_to_tpms_attest(),tpm2_openssl_compute_data()
qoute_sig:tpm2_convert_sig_load_plain()
nonce:ctx.extra_data.size,tpm2_util_bin_from_hex_or_file()
message_hashをどうするか
*/
static void show_options(struct sshbuf *optbuf, int in_critical)
{
	char *name, *arg, *hex, *value;
	struct sshbuf *options, *option = NULL;
	int r;
	u_char buf[BUFSIZ]; /*decode buffer*/
	unsigned long msg_len,sig_len,nonce_len,pcrs_len; /*decode*/

	if ((options = sshbuf_fromb(optbuf)) == NULL)
		fatal_f("sshbuf_fromb failed");
	while (sshbuf_len(options) != 0) {
		sshbuf_free(option);
		option = NULL;
		if ((r = sshbuf_get_cstring(options, &name, NULL)) != 0 ||
		    (r = sshbuf_froms(options, &option)) != 0)
			fatal_fr(r, "parse option");
		//printf("                %s", name);
		if (!in_critical &&
		    (strcmp(name, "permit-X11-forwarding") == 0 ||
		    strcmp(name, "permit-agent-forwarding") == 0 ||
		    strcmp(name, "permit-port-forwarding") == 0 ||
		    strcmp(name, "permit-pty") == 0 ||
		    strcmp(name, "permit-user-rc") == 0 ||
		    strcmp(name, "no-touch-required") == 0)) {
		//	printf("\n");
		} else if (in_critical &&
		    (strcmp(name, "force-command") == 0 ||
		    strcmp(name, "source-address") == 0)) {
			if ((r = sshbuf_get_cstring(option, &arg, NULL)) != 0)
				fatal_fr(r, "parse critical");
		//	printf(" %s\n", arg);
			free(arg);
		} else if (in_critical && strcmp(name, "verify-required") == 0) {
		//	printf("\n");
		} else if (sshbuf_len(option) > 0) {
			hex = sshbuf_dtob16(option);
			size_t hex_len=sshbuf_len(option);
			if ((r = sshbuf_get_cstring(option, &value, NULL)) != 0 )
				fatal_fr(r,"parse option");
			if(strcmp(name,"quote_msg.b64")==0){
				//logit("Certificate extension %s is support",name);
				msg_len=b64_pton(value,buf,sizeof(buf));
				message_from_cert(buf,msg_len);	
			}else if(strcmp(name,"quote_sig.b64")==0){
				//logit("Certificate extension %s is support",name);
				sig_len=b64_pton(value,buf,sizeof(buf));
				signature_from_cert(buf,sig_len);
			}else if(strcmp(name,"nonce_bin.b64")==0){
				//logit("Certificate extension %s is support",name);
				nonce_len=b64_pton(value,buf,sizeof(buf));
				nonce_from_cert(buf,nonce_len);
			}else if(strcmp(name,"quote_pcrs.b64")==0){
				//logit("Certificate extension %s is support",name);
				pcrs_len=b64_pton(value,buf,sizeof(buf));
				pcrs_from_cert(buf,pcrs_len);
			}
			if(ctx.msg_hash.size&&ctx.signature.size&&ctx.extra_data.size&&ctx.pcr_digest.size){
				bool res=verify();
					if(res==true){
						printf("ubuntu\n");
					}else{
						logit("Verify signature faied");
					}	
			}
		//	printf(" UNKNOWN OPTION: %s (len %zu)\n",hex,hex_len);
			sshbuf_reset(option);
			free(hex);
		}else
			printf(" UNKNOWN FLAG OPTION\n");
		free(name);
		if (sshbuf_len(option) != 0)
			fatal("Option corrupt: extra data at end");
	}
	sshbuf_free(option);
	sshbuf_free(options);
}

/*
show_options(key->cert->extension)
*/
static void print_cert(struct sshkey *key)
{
	char valid[64], *key_fp, *ca_fp;
	u_int i;

	key_fp = sshkey_fingerprint(key, fingerprint_hash, SSH_FP_DEFAULT);
	ca_fp = sshkey_fingerprint(key->cert->signature_key,
	    fingerprint_hash, SSH_FP_DEFAULT);
	if (key_fp == NULL || ca_fp == NULL)
		fatal_f("sshkey_fingerprint fail");
	sshkey_format_cert_validity(key->cert, valid, sizeof(valid));
/*
	printf("        Type: %s %s certificate\n", sshkey_ssh_name(key),sshkey_cert_type(key));
	printf("        Public key: %s %s\n", sshkey_type(key), key_fp);
	printf("        Signing CA: %s %s (using %s)\n",sshkey_type(key->cert->signature_key), ca_fp,key->cert->signature_type);
	printf("        Key ID: \"%s\"\n", key->cert->key_id);
	printf("        Serial: %llu\n", (unsigned long long)key->cert->serial);
	printf("        Valid: %s\n", valid);
	printf("        Principals: ");

	if (key->cert->nprincipals == 0)
		//printf("(none)\n");
	else {
		for (i = 0; i < key->cert->nprincipals; i++)
			printf("\n%s",key->cert->principals[i]);
		printf("\n");
	}
	//printf("        Critical Options: ");
	if (sshbuf_len(key->cert->critical) == 0)
	//	printf("(none)\n");
	else {
	//	printf("\n");
		show_options(key->cert->critical, 1);
	}
	//printf("        Extensions: ");
	if (sshbuf_len(key->cert->extensions) == 0)
	//	printf("(none)\n");
	else {
	//	printf("\n");
		show_options(key->cert->extensions, 0);
	}
*/
	if(sshbuf_len(key->cert->extensions)!=0)
		show_options(key->cert->extensions,0);
}

/*
 * print_cert(sturct *sshkey):2072
 * */
static void do_show_cert(struct passwd *pw)
{
	struct sshkey *key = NULL;
	struct stat st;
	int r, is_stdin = 0, ok = 0;
	FILE *f;
	char *cp, *line = NULL;
	const char *path;
	size_t linesize = 0;
	u_long lnum = 0;

	if (!have_identity)
		ask_filename(pw, "Enter file in which the key is");
	if (strcmp(identity_file, "-") != 0 && stat(identity_file, &st) == -1)
		fatal("%s: %s: %s", __progname, identity_file, strerror(errno));

	path = identity_file;
	if (strcmp(path, "-") == 0) {
		f = stdin;
		path = "(stdin)";
		is_stdin = 1;
	} else if ((f = fopen(identity_file, "r")) == NULL)
		fatal("fopen %s: %s", identity_file, strerror(errno));

	while (getline(&line, &linesize, f) != -1) {
		lnum++;
		sshkey_free(key);
		key = NULL;
		/* Trim leading space and comments */
		cp = line + strspn(line, " \t");
		if (*cp == '#' || *cp == '\0')
			continue;
		if ((key = sshkey_new(KEY_UNSPEC)) == NULL)
			fatal("sshkey_new");
		if ((r = sshkey_read(key, &cp)) != 0) {
			error_r(r, "%s:%lu: invalid key", path, lnum);
			continue;
		}
		if (!sshkey_is_cert(key)) {
			error("%s:%lu is not a certificate", path, lnum);
			continue;
		}
		ok = 1;
/*
		if (!is_stdin && lnum == 1)
			printf("%s:\n", path);
		else
			printf("%s:%lu:\n", path, lnum);
*/
		print_cert(key);
	}
	free(line);
	sshkey_free(key);
	fclose(f);
	exit(ok ? 0 : 1);
}


int main(int argc,char *argv[])
{
	int opt;
	int r;
	int show_cert;
	struct passwd *pw;
	struct sshkey *cert=NULL;
	extern int optind;
	/*extern char *optarg;*/
	
	/* Ensure that fds 0, 1 and 2 are open or directed to /dev/null */
	sanitise_stdfd();

	__progname = ssh_get_progname(argv[0]);

	seed_rng();

	log_init(argv[0], SYSLOG_LEVEL_INFO, SYSLOG_FACILITY_USER, 1);

	msetlocale();


	/* we need this for the home * directory.  */
	pw = getpwuid(getuid());
	if (!pw)
		fatal("No user exists for uid %lu", (u_long)getuid());
	pw = pwcopy(pw);
	if (gethostname(hostname, sizeof(hostname)) == -1)
		fatal("gethostname: %s", strerror(errno));
#if 0
	/* Remaining characters: dGjJSTWx */
	while ((opt = getopt(argc, argv, "L" "f:")) != -1) {
		switch (opt) {
		case 'L':
			show_cert = 1;
			break;
		case 'f':
			if (strlcpy(identity_file, optarg,sizeof(identity_file)) >= sizeof(identity_file))
				fatal("Identity filename too long");
			have_identity = 1;
			break;
		default:
			goto usage;
		}
	}
#endif
	argv+=optind;
	argc-=optind;
#if 0
	if(!have_identity){
usage:
		fprintf(stderr,"usage: %s [option?] "
			"certificate\n",__progname);
		exit(1);
	}
	
	if(show_cert)
		do_show_cert(pw);
#endif
#if 1		
	
	if(argc<1){
usage:
		fprintf(stderr,"usage: %s [option?] "
			"certificate\n",__progname);
	}
	if(strlcpy(identity_file,argv[0],sizeof(identity_file))>=sizeof(identity_file))
		fatal("Identity filename too long");
	have_identity=1;
		
	if (have_identity)
		do_show_cert(pw);
	return 0;
#endif
#if 0
	if((r=sshkey_load_cert(argv[0],&cert))!=0)
		fatal_r(r,"load certitificate %s",argv[0]);
	printf("sucesss");		
#endif
	
}
