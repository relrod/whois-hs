{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RecordWildCards #-}
{-# LANGUAGE TemplateHaskell #-}
{-# LANGUAGE ViewPatterns #-}

module Network.Whois
  ( WhoisServer (..)
  , WhoisError (..)
  , Connection (..)
  , Connector
  , defaultWhoisPort
  , serverFor
  , whois
  , whois1
  , whois1With
  , whoisServerFor
  , whoisServer
  , withDefaultQuery
  , runWhoisClient
  , runWhoisClient'
  , runWhoisClientWith
  , tldServList
  , arinWhoisServer
  , ianaWhoisServer
  ) where

import Control.Exception (bracket, bracketOnError)
import Control.Monad (void)
import Data.ByteString.Char8 (ByteString)
import qualified Data.ByteString.Char8 as BS
import Data.Char (isDigit, isSpace, toLower)
import Data.FileEmbed (embedStringFile)
import Data.List (dropWhileEnd, isInfixOf, isPrefixOf, isSuffixOf)
import Data.Maybe (fromMaybe)
import Network.Socket
  ( AddrInfo (..)
  , HostName
  , PortNumber
  , SocketType (Stream)
  , close
  , connect
  , defaultHints
  , getAddrInfo
  , socket
  )
import qualified Network.Socket.ByteString as NSB
import Network.URI (isIPv4address, isIPv6address)
import System.IO.Error (tryIOError)

-- | A WHOIS server is characterised by a 'HostName' and a 'PortNumber' to
-- which one connects and queries about an IP address or domain name. WHOIS
-- servers support many non-standard queries and some WHOIS servers don't
-- appear to respond meaningfully unless queried properly.
data WhoisServer = WhoisServer
  { whoisHostName   :: HostName
  , whoisPortNumber :: PortNumber
  , whoisQuery      :: ByteString
  } deriving (Show, Eq)

-- | A WHOIS request may fail for the following reasons.
data WhoisError =
    -- | The input 'HostName' is not a valid IP address and does not have a
    -- recognizable TLD from which to derive a WHOIS server.
    UnknownWhoisServer
    -- | The input 'HostName' has a TLD which is known not to have a WHOIS
    -- server. (Marked 'NONE' in 'tld_serv_list'.)
  | NoWhoisServer
    -- | The input 'HostName' has a TLD which only allows WHOIS via a web
    -- service (marked 'WEB' in 'tld_serv_list').
  | WebOnlyWhoisServer String
    -- | The input 'HostName' has a network protocol that is not supported
    -- in this client library. See 'isUnsupported'.
  | UnsupportedWhoisServer
    -- | The input 'HostName' is an invalid network address.
  | InvalidAddress
    -- | The WHOIS server could not be reached or the exchange failed.
  | NetworkError
  deriving (Show, Eq)

-- | A connection to a WHOIS server.
data Connection = Connection
  { sendQuery :: ByteString -> IO ()
  , receiveChunk :: IO ByteString
  , closeConnection :: IO ()
  }

-- | Establish a connection to a WHOIS host and port. Returns 'Nothing' if
-- no connection could be established.
type Connector = HostName -> PortNumber -> IO (Maybe Connection)

-- | The default WHOIS port number according to RFC 3912.
defaultWhoisPort :: PortNumber
defaultWhoisPort = 43

-- | The default query to send to whois servers, followed by the domain name.
defaultQuery :: ByteString
defaultQuery = ""

-- | Perform a WHOIS lookup and give either a 'WhoisError' or the
-- 'ByteString' body of the WHOIS response.
--
-- Examples:
--
-- > runWhoisClient "192.168.0.1"
-- > runWhoisClient "haskell.org"
-- > runWhoisClient "horse"
runWhoisClient :: HostName -> IO (Either WhoisError ByteString)
runWhoisClient queryHostName =
  case whoisServerFor queryHostName of
    Right server -> runWhoisClient' queryHostName server
    Left err -> pure (Left err)

-- | Perform a WHOIS lookup with a specific 'WhoisServer'.
runWhoisClient' :: HostName -> WhoisServer -> IO (Either WhoisError ByteString)
runWhoisClient' = runWhoisClientWith networkConnector

-- | Perform a WHOIS lookup with a specific 'WhoisServer' and connection.
runWhoisClientWith
  :: Connector
  -> HostName
  -> WhoisServer
  -> IO (Either WhoisError ByteString)
runWhoisClientWith connector queryHostName server = do
  response <- exchange connector server
    (whoisQuery server <> BS.pack queryHostName <> "\r\n")
  pure $ maybe (Left NetworkError) Right response

-- | Perform a WHOIS lookup with a specific server using a given connector,
-- returning the response body as a 'String'.
whois1With :: Connector -> String -> WhoisServer -> IO (Maybe String)
whois1With connector domain server =
  fmap (fmap BS.unpack) $ exchange connector server
    (whoisQuery server <> BS.pack domain <> "\r\n")

-- | Returns whois information from a particular server.
--
-- Returns 'Nothing' if the server name cannot be resolved, no address can be
-- connected to, or the request fails while reading the response.
whois1 :: String -> WhoisServer -> IO (Maybe String)
whois1 = whois1With networkConnector

-- | Send a request over a connection and read the response until the server
-- closes the connection.
exchange :: Connector -> WhoisServer -> ByteString -> IO (Maybe ByteString)
exchange connector server request = do
  attempted <- tryIOError $ connector
    (whoisHostName server)
    (whoisPortNumber server)
  case attempted of
    Left _ -> pure Nothing
    Right Nothing -> pure Nothing
    Right (Just conn) -> do
      response <- tryIOError $ bracket
        (pure conn)
        (\c -> void $ tryIOError $ closeConnection c)
        (\c -> do
          sendQuery c request
          receiveAll c [])
      pure $ either (const Nothing) Just response
  where
    receiveAll conn chunks = do
      chunk <- receiveChunk conn
      if BS.null chunk
        then pure $ BS.concat $ reverse chunks
        else receiveAll conn (chunk : chunks)

networkConnector :: Connector
networkConnector host port = do
  resolved <- tryIOError $ getAddrInfo
    (Just defaultHints { addrSocketType = Stream })
    (Just host)
    (Just $ show (fromIntegral port :: Int))
  case resolved of
    Left _ -> pure Nothing
    Right addrs -> connectAny addrs
  where
    connectAny [] = pure Nothing
    connectAny (addr : addrs) = do
      attempted <- tryIOError $ bracketOnError
        (socket (addrFamily addr) (addrSocketType addr) (addrProtocol addr))
        close
        (\sock -> do
          connect sock (addrAddress addr)
          pure sock)
      case attempted of
        Left _ -> connectAny addrs
        Right sock -> pure $ Just Connection
          { sendQuery = NSB.sendAll sock
          , receiveChunk = NSB.recv sock 4096
          , closeConnection = close sock
          }

{-| Returns whois information from the top-level and referral servers. -}
whois :: String -> IO (Maybe String, Maybe String)
whois a = do
  m <- lookupVia $ serverFor a
  n <- lookupVia $ referralServer =<< m
  return (m, n)
      where
        lookupVia = maybe (return Nothing) (whois1 a)

{-| Looks for a referral server in the response of a whois lookup. -}
getReferralServer :: String -> Maybe String
getReferralServer x =
    case filter (not . null) $ map afterColon $ filter isReferral $ crlfLines x of
      [] -> Nothing
      (r:_) -> Just r
  where
    crlfLines = map (takeWhile (/= '\r')) . lines
    isReferral m = any (`isInfixOf` map toLower m) ["referralserver: ", "whois server: "]
    afterColon y = case dropWhile (/= ':') y of
      ':' : ' ' : rest -> rest
      _ -> y

{-| Parse referral server into a WhoisServer. -}
parseReferralServer :: String -> Maybe WhoisServer
parseReferralServer = fromParts . splitOn ":" . removePrefix
    where
      fromParts [h] = Just $ WhoisServer h defaultWhoisPort defaultQuery
      fromParts [h, p] = case reads p :: [(Int, String)] of
        [(portNumber, "")] | portNumber >= 0 ->
          Just $ WhoisServer h (fromIntegral portNumber) defaultQuery
        _ -> Nothing
      fromParts _ = Nothing
      -- Drop the "whois://" prefix returned in ARIN's ReferralServer fields
      removePrefix = reverse . takeWhile (/= '/') . reverse

referralServer :: String -> Maybe WhoisServer
referralServer a = parseReferralServer =<< getReferralServer a

-- | Given an IP address or domain name, attempt to figure out which whois
-- server to use.
serverFor :: String -> Maybe WhoisServer
serverFor a
  | isIPAddress a     = either (const Nothing) Just $ whoisServerFor a
  | '.' `notElem` a   = Nothing
  | otherwise         = either (const Nothing) Just $ whoisServerFor a

-- | Determine what 'WhoisServer' to query based on 'HostName'.
whoisServerFor :: HostName -> Either WhoisError WhoisServer
whoisServerFor (map toLower -> hostName)
  | isIPAddress hostName = pure arinWhoisServer
  | isMalformedIPAddress hostName = Left InvalidAddress
  | '.' `notElem` hostName = pure ianaWhoisServer
  | isDomainName hostName = newDefaultTLD suffix (lookup suffix tldServList)
  | otherwise = Left InvalidAddress
  where
    suffix = dropWhile (/= '.') hostName

    newDefaultTLD
      :: String
      -> Maybe (Either WhoisError WhoisServer)
      -> Either WhoisError WhoisServer
    newDefaultTLD = fromMaybe . pure . newTLDWhoisServer

arinWhoisServer :: WhoisServer
arinWhoisServer = WhoisServer "whois.arin.net" defaultWhoisPort "n + "

ianaWhoisServer :: WhoisServer
ianaWhoisServer = WhoisServer "whois.iana.org" defaultWhoisPort ""

newTLDWhoisServer :: String -> WhoisServer
newTLDWhoisServer suffix = WhoisServer ("whois.nic" <> suffix) defaultWhoisPort ""

-- | When querying the Verisign gTLDs (e.g. .com, .net...) thin registry
-- servers for a domain the program will automatically prepend the 'domain'
-- keyword to only show domain records. The 'nameserver' or 'registrar'
-- keywords must be used to show other kinds of records.
--
-- See ICANN's WHOIS specification:
-- https://www.icann.org/en/system/files/files/registry-agmt-app5-22sep05-en.pdf
verisignWhoisServer :: HostName -> WhoisServer
verisignWhoisServer ws = WhoisServer ws defaultWhoisPort "domain "

-- | Construct a 'WhoisServer' with 'defaultWhoisPort' and
-- 'withDefaultQuery'.
whoisServer :: HostName -> WhoisServer
whoisServer hostName =
  withDefaultQuery $ WhoisServer hostName defaultWhoisPort ""

-- | Determine the default query for a given WHOIS server.
--
--  * When querying whois.arin.net for IP addresses, use the "n + " query.
--
--  * When querying whois.denic.de for domain names and no other flags have
--    been specified, the program will automatically add the flag -T dn,ace.
--
--  * When querying whois.dk-hostmaster.dk for domain names and no other
--    flags have been specified, the program will automatically add the flag
--    --show-handles.
withDefaultQuery :: WhoisServer -> WhoisServer
withDefaultQuery ws = case whoisHostName ws of
  "whois.arin.net" -> ws { whoisQuery = "n + " }
  "whois.denic.de" -> ws { whoisQuery = "-T dn,ace " }
  "whois.punktum.dk" -> ws { whoisQuery = "--show-handles " }
  "whois.dk-hostmaster.dk" -> ws { whoisQuery = "--show-handles " }
  _ -> ws

-- | A lookup table from TLD to possible 'HostName'.
--
-- This table is derived from https://github.com/rfc1036/whois
tldServList :: [(String, Either WhoisError WhoisServer)]
tldServList =
  pure content
    >>= lines
    >>= removeComments
    >>= parseWhoisServer . words
  where
    content = $(embedStringFile "data/tld_serv_list")

    removeComments =
        filter (not . null)
      . map skipTrailingSpace
      . take 1
      . splitOn "#"

    skipTrailingSpace = dropWhileEnd isSpace

    parseWhoisServer line = case line of
      [] -> []
      [tld] -> [(tld, Left UnknownWhoisServer)]
      [tld, "NONE"] -> [(tld, Left NoWhoisServer)]
      [tld, "WEB", url] -> [(tld, Left (WebOnlyWhoisServer url))]
      [tld, "VERISIGN", ws] -> [(tld, Right (verisignWhoisServer ws))]
      [tld, "RECURSIVE", ws] -> [(tld, Right (whoisServer ws))]
      [tld, ws] | isUnsupported ws -> [(tld, Left UnsupportedWhoisServer)]
      [tld, ws] -> [(tld, Right (whoisServer ws))]
      tld : _ -> [(tld, Left UnsupportedWhoisServer)]

-- | Determine if a string in 'tld_serv_list' indicates a special protocol.
-- In the 'whois' program these have their own network client handlers not
-- yet supported in this library.
isUnsupported :: String -> Bool
isUnsupported = (`elem` ["AFILIAS", "ARPA", "IP6"])

-- | Determine if a 'HostName' is a valid IPv4 or IPv6 address.
isIPAddress :: HostName -> Bool
isIPAddress addr = isIPv4address addr || isIPv6address addr

-- | Determine if a 'HostName' is an invalid network address.
isMalformedIPAddress :: HostName -> Bool
isMalformedIPAddress addr =
  all isDigitOrDot addr && not (isIPv4address addr) ||
  ':' `elem` addr       && not (isIPv6address addr)
  where
    isDigitOrDot c = isDigit c || c == '.'

isDomainName :: HostName -> Bool
isDomainName = all validLabel . splitOn "."
  where
    validLabel label =
      not (null label) &&
      not ("-" `isPrefixOf` label) &&
      not ("-" `isSuffixOf` label)

-- | Extract a list of TLDs from a file where each line contains one TLD.
--
-- Strip comments and empty lines away.
parseTLDs :: String -> [String]
parseTLDs = filter (not . isComment) . lines . map toLower
  where
    isComment s = null s || "#" `isPrefixOf` s

-- | Splits on any number of single separators
--
-- 'splitOn ".-" "a.b-c.d" == ["a","b","c","d"]'
splitOn :: Eq a => [a] -> [a] -> [[a]]
splitOn _sep [] = []
splitOn seps xs = case span (`notElem` seps) xs of
  (ys, []) -> [ys]
  (ys, rest) -> ys : splitOn seps (drop 1 rest)
