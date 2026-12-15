////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
//  AesOfbOutput
//
//  Outputs bytes from an AES OFB stream. Key and IV are taken from command line. Bytes are output as hex
//
//  This is free and unencumbered software released into the public domain - January 2018 waterjuice.org
////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////

////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
//  IMPORTS
////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stdbool.h>
#include "WjCryptLib_AesOfb.h"

////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
//  DEFINITIONS
////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////

#ifndef __min
   #define __min( x, y )  (((x) < (y))?(x):(y))
#endif

////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
//  CONSTANTS
////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////

#define BUFFER_SIZE             1024

////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
//  FUNCTIONS
////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////

////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
//  ReadHexData
//
//  Reads a string as hex and places it in Data. *pDataSize on entry specifies maximum number of bytes that can be
//  read, and on return is set to how many were read. This will be zero if it failed to read any.
//  This function ignores 0x prefixes and any character that isn't a hex character.
//  Returns false if there are more hex digits than fit in Data, or an odd number of them. Otherwise returns true.
////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
static
bool
    ReadHexData
    (
        char const*         HexString,          // [in]
        uint8_t*            Data,               // [out]
        uint32_t*           pDataSize           // [in out]
    )
{
    uint32_t        i;
    char            holdingBuffer [3] = {0};
    uint32_t        holdingBufferIndex = 0;
    unsigned        hexToNumber;
    unsigned        outputIndex = 0;

    for( i=0; i<strlen(HexString); i++ )
    {
        if(     0 == holdingBufferIndex
            &&  '0' == HexString[i]
            &&  ( 'x' == HexString[i+1] || 'X' == HexString[i+1] ) )
        {
            // This 0 starts a 0x prefix rather than a byte, so skip it. The x is skipped as it isn't a hex character.
            continue;
        }

        if(     ( HexString[i] >= '0' && HexString[i] <= '9' )
            ||  ( HexString[i] >= 'A' && HexString[i] <= 'F' )
            ||  ( HexString[i] >= 'a' && HexString[i] <= 'f' ) )
        {
            if( outputIndex == *pDataSize )
            {
                // No space for this digit.
                return false;
            }

            holdingBuffer[holdingBufferIndex] = HexString[i];
            holdingBufferIndex += 1;

            if( 2 == holdingBufferIndex )
            {
                // Have two digits now so read it as a byte.
                sscanf( holdingBuffer, "%x", &hexToNumber );
                Data[outputIndex] = (uint8_t) hexToNumber;
                outputIndex += 1;
                holdingBufferIndex = 0;
            }
        }
    }

    *pDataSize = outputIndex;

    // A digit still in the holding buffer means there was an odd number of them.
    return 0 == holdingBufferIndex;
}

////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
//  ReadNumber
//
//  Reads a string as a decimal number and places it in *pNumber. Leading whitespace is skipped. Returns false if the
//  rest of the string is not entirely a number, or if the number is negative or does not fit in 32 bits.
////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
static
bool
    ReadNumber
    (
        char const*         String,             // [in]
        uint32_t*           pNumber             // [out]
    )
{
    char*               end;
    unsigned long long  number;

    number = strtoull( String, &end, 10 );

    // Look for a minus sign, as strtoull accepts one and returns a positive number anyway. If the number is too large
    // for strtoull then it returns the largest possible value, which the last check rejects.
    if( end == String || '\0' != *end || NULL != strchr( String, '-' ) || number > UINT32_MAX )
    {
        return false;
    }

    *pNumber = (uint32_t)number;
    return true;
}

////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
//  main
//
//  Program entry point
////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
int
    main
    (
        int             ArgC,
        char**          ArgV
    )
{
    uint32_t        numBytes;
    uint32_t        i;
    uint8_t         buffer [BUFFER_SIZE];
    uint32_t        amountLeft;
    uint32_t        chunk;
    AesOfbContext   aesOfb;
    uint8_t         key [AES_KEY_SIZE_256];
    uint32_t        keySize = sizeof(key);
    uint8_t         IV [AES_OFB_IV_SIZE];
    uint32_t        IVSize = sizeof(IV);

    if( 4 != ArgC )
    {
        printf(
            "Syntax\n"
            "   AesOfbOutput <Key> <IV> <NumBytes>\n"
            "     <Key> - 128, 192, or 256 bit written as hex\n"
            "     <IV>  - 128 bit written as hex\n"
            "     <NumBytes> - Number of bytes of stream to output\n" );
        return 1;
    }

    if( !ReadHexData( ArgV[1], key, &keySize )
     || ( AES_KEY_SIZE_128 != keySize && AES_KEY_SIZE_192 != keySize && AES_KEY_SIZE_256 != keySize ) )
    {
        printf( "Invalid key size. Must be 128, 192, or 256 bits\n" );
        return 1;
    }

    if( !ReadHexData( ArgV[2], IV, &IVSize ) || AES_OFB_IV_SIZE != IVSize )
    {
        printf( "Invalid IV size. Must be 128 bits\n" );
        return 1;
    }

    if( !ReadNumber( ArgV[3], &numBytes ) )
    {
        printf( "Invalid number of bytes. Must be a whole number from 0 to 4294967295\n" );
        return 1;
    }

    AesOfbInitialiseWithKey( &aesOfb, key, keySize, IV );

    amountLeft = numBytes;
    while( amountLeft > 0 )
    {
        chunk = __min( amountLeft, BUFFER_SIZE );
        AesOfbOutput( &aesOfb, buffer, chunk );
        amountLeft -= chunk;

        for( i=0; i<chunk; i++ )
        {
            printf( "%2.2x", buffer[i] );
        }
    }

    printf( "\n" );

    return 0;
}
