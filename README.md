# wireguard QR Code Config Gen
Simple little script to help make creating wireguard client configs a little easier.
The script will create both a split config and a full tunnel config. as well as a qr code for each allowing you a quicker way to import the configurations.

Then just add your generated public key and ip to the peers on the server side.

Use the `.cfg.example` file to create your own `.cfg` file that can be used to fill in your own wireguard instance information

The resulting config will be saved in the `exports` folder with a `DEVICENAME` subfolder containing the qrcodes, keypairs, the two config files (split, full)

USAGE: wg_config_gen.py -d DEVICE_NAME -ip CLIENTIP/CIDR -c .cfg

