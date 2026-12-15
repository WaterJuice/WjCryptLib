////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
//  Rc4Output
//
//  Outputs bytes from an RC4 stream. Key is taken from command line. Bytes are output as hex
//
//  This is free and unencumbered software released into the public domain - June 2013 waterjuice.org
////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////

////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
//  IMPORTS
////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stdbool.h>
#include "WjCryptLib_Rc4.h"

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
    char*           string;
    uint32_t        numBytes;
    uint32_t        i;
    uint8_t         buffer [BUFFER_SIZE];
    uint32_t        amountLeft;
    uint32_t        chunk;
    Rc4Context      rc4 = {0};
    uint32_t        dropN = 0;

    if( 3 != ArgC  &&  4 != ArgC )
    {
        printf(
            "Syntax\n"
            "   Rc4Output <Key> <NumBytes> [DropN]\n" );
        return 1;
    }

    string = ArgV[1];
    if( !ReadNumber( ArgV[2], &numBytes ) )
    {
        printf( "Invalid number of bytes. Must be a whole number from 0 to 4294967295\n" );
        return 1;
    }
    if( 4 == ArgC && !ReadNumber( ArgV[3], &dropN ) )
    {
        printf( "Invalid number of bytes to drop. Must be a whole number from 0 to 4294967295\n" );
        return 1;
    }

    if( 0 != Rc4Initialise( &rc4, string, (uint32_t)strlen(string), dropN ) )
    {
        printf( "Invalid key. Must not be empty\n" );
        return 1;
    }

    amountLeft = numBytes;
    while( amountLeft > 0 )
    {
        chunk = __min( amountLeft, BUFFER_SIZE );
        Rc4Output( &rc4, buffer, chunk );
        amountLeft -= chunk;

        for( i=0; i<chunk; i++ )
        {
            printf( "%2.2x", buffer[i] );
        }
    }

    printf( "\n" );

    return 0;
}
