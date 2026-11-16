


### Build方法

```
git clone https://github.com/shunsuke101/openssh-portable.git
cd openssh-portable
autoreconf
./configure --with-tpm2
make
make ssh-verify-platform-attestation
```
### 証明書の格納

```
SSH_DIR=$HOME/.ssh
TEST_DIR=$HOME/test/ssh-attestation
ssh-keygen -f ${SSH_DIR}/ca.key -t ed25519
ssh-keygen -f ${SSH_DIR}/test_cert -t ed25519
mkdir -p ${TEST_DIR}
tpm2_createprimary -C o -c ${TEST_DIR}/primary.ctx -G rsa2048 -g sha256
tpm2_create -C ${TEST_DIR}/primary.ctx -u ${TEST_DIR}/ak.pub -r ${TEST_DIR}/ak.priv -G ecc:ecdsa:null -g sha256 -a "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|restricted|sign"
tpm2_load -C ${TEST_DIR}/primary.ctx -u ${TEST_DIR}/ak.pub -r ${TEST_DIR}/ak.priv -c ${TEST_DIR}/ak.ctx
openssl rand -out ${TEST_DIR}/nonce.bin 20
tpm2_quote -c ${TEST_DIR}/ak.ctx -l sha256:0,1,2,3,4,5,6,7,8,9,10 -q ${TEST_DIR}/nonce.bin -m ${TEST_DIR}/quote.msg -s ${TEST_DIR}/quote.sig -o ${TEST_DIR}/quote.pcrs -F values

base64 -w0 ${TEST_DIR}/quote.msg > ${TEST_DIR}/quote_msg.b64
base64 -w0 ${TEST_DIR}/quote.sig > ${TEST_DIR}/quote_sig.b64
base64 -w0 ${TEST_DIR}/nonce.bin > ${TEST_DIR}/nonce_bin.b64
base64 -w0 ${TEST_DIR}/quote.pcrs > ${TEST_DIR}/quote_pcrs.b64

ssh-keygen -s $SSH_DIR/ca.key -I certificate_test -n lab-student -z 1 \
	-O extension:quote_msg.b64="$(cat ${TEST_DIR}/quote_msg.sb64)"\
	-O extension:quote_sig.b64="$(cat ${TEST_DIR}/quote_sig.b64)"\
	-O extension:nonce_bin.b64="$(cat ${TEST_DIR}/nonce_bin.b64)"\
	-O extension:quote_pcrs.b64="$(cat ${TEST_DIR}/quote_pcrs.b64)"\
	$SSH_DIR/test_cert.pub
```
### サーバーの認証
TrustedUserCAKeys 証明書を発行する、ca公開鍵を指定する。
AuthorizedPrincipalsCommand、証明書に格納されている内容をこのコマンドに引数として取り入れ、principalを動的に制御することができる
AuthorizedPrincipalsCommandUser、princiapl名を定義する

```
TrustedUserCAKeys /etc/ssh/ca.key.pub
AuthorizedPrincipalsCommand /usr/local/sbin/ssh-verify-platform-att
estation %u %t %k
AuthorizedPrincipalsCommandUser lab-student
AuthorizedPrincipalsCommand /usr/local/sbin/ssh-verify-platform-attestaion %u %t %k

```

