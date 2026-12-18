**Unreleased**

* Cylance now uses the Splunk SOAR SDK and requires SOAR 7.0.0 or later and Python 3.13.
* The new Make Request action uses the configured Cylance credentials, requires TLS certificate verification, and combines inline and separate query parameters.
* Native SOAR tables display full IP arrays in List Endpoints and Hunt File. IP and MAC element datapaths now end in `.*`.
* Quoted Cylance scores now return as numbers, and antivirus scores are numeric or null. List Zones accepts null policy IDs, and Get System Info includes the device ID in its summary.
* Get File limits download and extraction sizes and improves Vault error messages. Block Hash preserves the default category, and Unblock Hash verifies absence after a generic 404.
