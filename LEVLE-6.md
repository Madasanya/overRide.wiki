# Program behavior

The binary prints a string and prompts for a user input. After the user enters an arbitrary string, the program terminate with after printing `Invalid Password`.

```bash
level06@OverRide:~$ ./level06 
***********************************
*		level06		  *
***********************************
-> Enter Login: 0
***********************************
***** NEW ACCOUNT DETECTED ********
***********************************
-> Enter Serial: 0
```

# Static analysis 

## Ghidra

``` c
#include <stdio.h>
#include <string.h>

int auth(char *param_1, unsigned int param_2)
{
   size_t sVar1;
   unsigned int uVar2;
   int local_18;
   unsigned int local_14;
   
   sVar1 = strcspn(param_1,"\n");
   param_1[sVar1] = '\0';
   sVar1 = strnlen(param_1,0x20);
   if ((int)sVar1 < 6) {
      uVar2 = 1;
   }
   else {
      if (0) {
         puts("\x1b[32m.---------------------------.");
         puts("\x1b[31m| !! TAMPERING DETECTED !!  |");
         puts("\x1b[32m\'---------------------------\'");
         uVar2 = 1;
      }
      else {
         local_14 = ((int)param_1[3] ^ 0x1337U) + 0x5eeded;
         for (local_18 = 0; local_18 < (int)sVar1; local_18 = local_18 + 1) {
            if (param_1[local_18] < ' ') {
               return 1;
            }
            local_14 = local_14 + ((int)param_1[local_18] ^ local_14) % 0x539;
         }
         printf("Check: %u\n", local_14);
         if (param_2 == local_14) {
            uVar2 = 0;
         }
         else {
            uVar2 = 1;
         }
      }
   }
   return uVar2;
}

void main(void)
{
    int n;
    char name[32];
    printf("Enter a name: \n");
    fgets(name, 0x20, stdin);
    printf("Enter a serial: \n");
    scanf("%u", &n);
    printf("Name: %s", name);
    printf("Serial: %u\n", n);
    int ret = auth(name, n);
    if (ret == 0)
    {
        printf("Auth success\n");
    }
    else
    {
        printf("Auth failed\n");
    }
}
```

## Code Analysis

The `auth()` function implements a custom iterative checksum algorithm
to validate the supplied name and serial number.

First, the function removes the newline character and checks that the
input contains at least six characters:

``` c
sVar1 = strnlen(param\\\_1, 0x20);
if ((int)sVar1 < 6) {
    uVar2 = 1;
}
```

It then initializes an unsigned integer using the ASCII value of the
fourth character (index 3), a bitwise XOR operation, and a fixed offset:

``` c
local\\\_14 = ((int)param\\\_1\\\[3] ^ 0x1337U) + 0x5eeded;
```

This can be expressed mathematically as:

\[ x\_0 = (c\_3 `\\\\oplus `{=tex}0x1337) + 0x5eeded ]

Where (c\_i) represents the ASCII value of the character at position (i).

Next, the function iterates over every character in the input.
Characters with ASCII values below 32 are rejected:

``` c
if (param\\\_1\\\[local\\\_18] < ' ') {
    return 1;
}
```

For each remaining character, the checksum is updated using the
following statement:

``` c
local\\\_14 = local\\\_14 +
    ((int)param\\\_1\\\[local\\\_18] ^ local\\\_14) % 0x539;
```

Since `0x539` is 1337 in decimal, the update can be written as:

\[ `\\\\boxed{x\\\_{i+1} = x\\\_i + ((c\\\_i \\\\oplus x\\\_i) \\\\bmod 1337)}`{=tex} ]

The resulting checksum is carried over to the next iteration, making
each calculation dependent on the previous one.

After processing all characters, the final checksum is compared against
the serial number supplied by the user:

``` c
if (param\\\_2 == local\\\_14) {
    uVar2 = 0;
}
```

Authentication succeeds if both values match.

## Example Calculation

For the input `000000`, every character has an ASCII value of 48.

The initial checksum is:

\[ x\_0 = (48 `\\\\oplus `{=tex}0x1337) + 0x5eeded ]

\[ x\_0 = 6226164 ]

Applying the iterative equation to all six characters produces the
following results:

&#x20;      Step    Checksum

\---

&#x20;   Initial   6,226,164
1   6,227,208
2   6,228,055
3   6,228,380
4   6,229,030
5   6,230,298
6   6,231,529



Therefore, the valid serial number for the name `000000` is **6231529**.

## Input Calculation Tool

A small utility was developed to automate the checksum calculation and
generate the corresponding serial number for a given name.

The source code of this utility can be found in
`/resources/auth\\\_calc.c`.




# Design payload

Since format variable for `scanf` function is **%d**. So we need to convert hex value `0x1337cffb` to decimal `322424827`

# Exploit

```bash

level03@OverRide:~$ ./level03 
***********************************
*		level03		**
***********************************
Password:322424827
$ whoami
level04
$ cat /home/users/level04/.pass    
kgv3tkEb9h2mLkRsPkXRfc2mHbjMxQzvb2FrgKkf
$ 

```


# Pass

```
kgv3tkEb9h2mLkRsPkXRfc2mHbjMxQzvb2FrgKkf
```