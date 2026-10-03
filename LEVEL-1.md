# Binary execution

The binary prints a header and prompts for a username for continuing. After input it terminates when input validation failed of the username.

```bash
level01@OverRide:~$ ./level01 
********* ADMIN LOGIN PROMPT *********
Enter Username: level02
verifying username....

nope, incorrect username...

level01@OverRide:~$
```

If the username passes the validation, the input of a passowrd is prompted. A wrong password terminates the execution.

```bash
level01@OverRide:~$ ./level01 
********* ADMIN LOGIN PROMPT *********
Enter Username: dat_wil
verifying username....

Enter Password: 
1234
nope, incorrect password...

level01@OverRide:~$
```

# Ghidra 

With decompiling the file with Ghidra 3 main functions have been identified: main, verify_user_name and verify_password. The main obtains the two user inputs (username and password) and passes them to the other functions. The password is only prompted for when the username passed the verification.

**main**
```C
undefined4 main(void)

{
   undefined4 uVar1;
   int iVar2;
   char *pcVar3;
   char local_54 [64];
   int local_14;
   
   pcVar3 = local_54;
   for (iVar2 = 0x10; iVar2 != 0; iVar2 = iVar2 + -1) {
      pcVar3[0] = '\0';
      pcVar3[1] = '\0';
      pcVar3[2] = '\0';
      pcVar3[3] = '\0';
      pcVar3 = pcVar3 + 4;
   }
   local_14 = 0;
   puts("********* ADMIN LOGIN PROMPT *********");
   printf("Enter Username: ");
   fgets(&a_user_name,0x100,stdin);
   local_14 = verify_user_name();
   if (local_14 == 0) {
      puts("Enter Password: ");
      fgets(local_54,100,stdin);
      local_14 = verify_user_pass(local_54);
      if ((local_14 == 0) || (local_14 != 0)) {
          puts("nope, incorrect password...\n");
          uVar1 = 1;
      }
      else {
          uVar1 = 0;
      }
   }
   else {
      puts("nope, incorrect username...\n");
      uVar1 = 1;
   }
   return uVar1;
}
```

**verify_user_name**

```C
int verify_user_name(void)

{
   int iVar1;
   byte *pbVar2;
   byte *pbVar3;
   undefined1 uVar4;
   undefined1 uVar5;
   byte bVar6;
   
   bVar6 = 0;
   uVar4 = &stack0xfffffff4 < (undefined1 *)0x10;
   uVar5 = &stack0x00000000 == (undefined1 *)0x1c;
   puts("verifying username....\n");
   iVar1 = 7;
   pbVar2 = &a_user_name;
   pbVar3 = (byte *)"dat_wil";
   do {
      if (iVar1 == 0) break;
      iVar1 = iVar1 + -1;
      uVar4 = *pbVar2 < *pbVar3;
      uVar5 = *pbVar2 == *pbVar3;
      pbVar2 = pbVar2 + (uint)bVar6 * -2 + 1;
      pbVar3 = pbVar3 + (uint)bVar6 * -2 + 1;
   } while ((bool)uVar5);
   return (int)(char)((!(bool)uVar4 && !(bool)uVar5) - uVar4);
}
```

**verify_password**

```C
int verify_user_pass(byte *param_1)

{
   int iVar1;
   byte *pbVar2;
   undefined1 in_CF;
   undefined1 in_ZF;
   
   iVar1 = 5;
   pbVar2 = (byte *)"admin";
   do {
      if (iVar1 == 0) break;
      iVar1 = iVar1 + -1;
      in_CF = *param_1 < *pbVar2;
      in_ZF = *param_1 == *pbVar2;
      param_1 = param_1 + 1;
      pbVar2 = pbVar2 + 1;
   } while ((bool)in_ZF);
   return (int)(char)((!(bool)in_CF && !(bool)in_ZF) - in_CF);
}
```

# Code analysis / Exploit

After decompiling the code with Ghidra and a first analysis we can see, that the first user input for the username is compared agains the string 

```bash
dat_wil
```
The password check does not provide any shell or print of the necessary .pass content fo go to the next level.

Using the vulnerability that the user inputs are not sanatized and we can overflow the buffer, a shellcode injection and return value modification to execute this shell will be the necessary approach.

```bash
cat /home/users/level02/.pass
```

and is

```
PwBLgNa8p8MTKW57S7zxVAQCxnCpV8JqTTs9XEBv
```