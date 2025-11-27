code 1 
this code is mainly designed to calculate all four partitions of the disk image provided. The first 2 partitions are valid containing information regarding the disk image but partition 3 and 4 both have problems due to the header in the partition so the code outputs the partitions as 0 

code starts with an importation of libraries 
struct is needed to convert python values as it is needed for reading binary data from disk image
hashlib is mainly used to provide hash functions
os is operating system functions like checking if files exist

then comes the hash verification where md5 hash and sha1 hash are both inserted to verify the file hasn’t been modified or damaged

partition table function has then been defined then checks bytes dor mbr signature as well as gpt signature if signature is missing then it is not mbe but if it’s gpt it stops analysing cause script is meant to be for mbr only

so to enter the loop of the partition the partition table starts at byte 446 in mbr 
each partition entry is 16 bytes long so second partition would start at 462
size of partitions get split into sectors which are blocks of 512 bytes

then convert sector size to gigabytes which is calculated by multiplying the sector by 512 then divide by 1 billion to get it converted to gb

after that a storage point is made to store the partition info and converts the type code to hexadecimal so it can be readable by humans
in order for the results to be displayed a loop needs to go through all partitions present in order to print out their information
during the process a dictionary is made in order to translate certain codes into human readable names and if the type code is not in the dictionary of the human readable names
then after the type code gets translated the code checks if the file exists and gets the size of the file




code 2

importing operating system library and regular expressions to search patterns in binary data
then a dictionary is being defined in order to check the given folder path
if the folder with registry files already exists then the code continues normally
the files have been defined by their name and will be checked In order to confirm that they exist
first the software file will be opened and read into binary mode while reading the entire file into memory as bytes and creates an empty set to store the apps that were found without any duplicates 
now moving to the user accounts the system needs to filter the users so that only real users exist so it filters out the users in system and default so it keeps only the user
then next comes usb history analysis where the code is meant to find the usb storage devices used within the disk image and their product ids
then at the end the code loops through all registry files added to the dictionary then opens and reads each one of them to search for evidence of suspicious files if any command returns true then at least 1 item in the list has matched 
