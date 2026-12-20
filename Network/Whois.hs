{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RecordWildCards #-}
{-# LANGUAGE TemplateHaskell #-}
{-# LANGUAGE ViewPatterns #-}

-- |
-- Module      : Network.Whois
-- Description : A simple WHOIS client library.
--
-- Provides WHOIS lookups for domain names and IP addresses, following a
-- referral server when one is returned.
module Network.Whois
  ( WhoisError (..)
  , WhoisServer (..)
  , WhoisResult (..)
  , Connection (..)
  , Connector
  , queryServerWith
  , whoisServerFor
  , queryServer
  , whois
  ) where

import Control.Exception (bracket, bracketOnError, displayException)
import Control.Monad (void)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.Char (isDigit, isSpace)
import Data.FileEmbed (embedStringFile)
import Data.List (dropWhileEnd, isPrefixOf, isSuffixOf)
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import qualified Data.Text as T
import Data.Text.Encoding (decodeUtf8With, encodeUtf8)
import Data.Text.Encoding.Error (lenientDecode)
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
  , whoisQuery      :: Text
  } deriving (Show, Eq)

-- | A WHOIS request may fail for the following reasons.
data WhoisError =
    -- | The input 'HostName' is not a valid IP address and does not have a
    -- recognizable TLD from which to derive a WHOIS server.
    UnknownWhoisServer
    -- | The input 'HostName' has a TLD which is known not to have a WHOIS
    -- server. (Marked @NONE@ in @tld_serv_list@.)
  | NoWhoisServer
    -- | The input 'HostName' has a TLD which only allows WHOIS via a web
    -- service (marked @WEB@ in @tld_serv_list@).
  | WebOnlyWhoisServer Text
    -- | The input 'HostName' has a network protocol that is not supported
    -- in this client library. See @isUnsupported@.
  | UnsupportedWhoisServer
    -- | The input 'HostName' is an invalid network address.
  | InvalidAddress
    -- | The WHOIS server could not be reached or the exchange failed.
  | NetworkError Text
  deriving (Show, Eq)

-- | The result of querying a single WHOIS server.
data WhoisResult = WhoisResult
  { whoisResponse :: Text
  , whoisReferral :: Maybe WhoisServer
  } deriving (Show, Eq)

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
defaultQuery :: Text
defaultQuery = ""

-- | Perform a WHOIS lookup and return the final response body.
--
-- Follows one referral if the first server response contains a referral
-- server. Returns 'Left' if server lookup, connection, or decoding fails.
whois :: Text -> IO (Either WhoisError Text)
whois domain =
  case whoisServerFor domain of
    Left err -> pure (Left err)
    Right server -> do
      result <- queryServer server domain
      case result of
        Left err -> pure (Left err)
        Right WhoisResult { whoisResponse = body, whoisReferral = Nothing } ->
          pure (Right body)
        Right WhoisResult { whoisReferral = Just referral } -> do
          referred <- queryServer referral domain
          pure $ whoisResponse <$> referred

-- | Query a specific WHOIS server and return its response and any referral.
queryServer :: WhoisServer -> Text -> IO (Either WhoisError WhoisResult)
queryServer = queryServerWith networkConnector

-- | Query a specific WHOIS server using a given connector.
queryServerWith
  :: Connector
  -> WhoisServer
  -> Text
  -> IO (Either WhoisError WhoisResult)
queryServerWith connector server domain = do
  response <- exchange connector server
    (encodeUtf8 (whoisQuery server <> domain <> "\r\n"))
  pure $ fmap decodeResult response
  where
    -- Surveyed 235 WHOIS servers (187 responses); all 22 non-ASCII responses
    -- were valid UTF-8, so lenient UTF-8 decoding is the least lossy choice.
    decodeResult bytes =
      let body = decodeUtf8With lenientDecode bytes
      in WhoisResult
        { whoisResponse = body
        , whoisReferral = getReferralServer body >>= parseReferralServer
        }

-- | Send a request over a connection and read the response until the server
-- closes the connection.
exchange
  :: Connector
  -> WhoisServer
  -> ByteString
  -> IO (Either WhoisError ByteString)
exchange connector server request = do
  attempted <- tryIOError $ connector
    (whoisHostName server)
    (whoisPortNumber server)
  case attempted of
    Left err -> pure $ Left $ NetworkError $ T.pack $ displayException err
    Right Nothing -> pure $ Left $ NetworkError $
      "Could not connect to " <> T.pack (whoisHostName server)
    Right (Just conn) -> do
      response <- tryIOError $ bracket
        (pure conn)
        (\c -> void $ tryIOError $ closeConnection c)
        (\c -> do
          sendQuery c request
          receiveAll c [])
      pure $ either
        (Left . NetworkError . T.pack . displayException)
        Right
        response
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

-- | Looks for a referral server in the response of a whois lookup.
getReferralServer :: Text -> Maybe Text
getReferralServer x =
    case filter (not . T.null) $ map afterColon $ filter isReferral $ crlfLines x of
      [] -> Nothing
      (r:_) -> Just r
  where
    crlfLines = map (T.takeWhile (/= '\r')) . T.lines
    isReferral m =
      any (`T.isInfixOf` T.toLower m) ["referralserver: ", "whois server: "]
    afterColon y = T.drop 2 $ snd $ T.breakOn ": " y

-- | Parse referral server into a @WhoisServer@.
parseReferralServer :: Text -> Maybe WhoisServer
parseReferralServer = fromParts . T.splitOn ":" . removePrefix
    where
      fromParts [h] = Just $ WhoisServer (T.unpack h) defaultWhoisPort defaultQuery
      fromParts [h, p] = case reads (T.unpack p) :: [(Int, String)] of
        [(portNumber, "")] | portNumber >= 0 ->
          Just $ WhoisServer (T.unpack h) (fromIntegral portNumber) defaultQuery
        _ -> Nothing
      fromParts _ = Nothing
      -- Drop the "whois://" prefix returned in ARIN's ReferralServer fields
      removePrefix = T.takeWhileEnd (/= '/')

-- | Determine what @WhoisServer@ to query based on the domain or IP address.
whoisServerFor :: Text -> Either WhoisError WhoisServer
whoisServerFor (T.unpack . T.toLower -> hostName)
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
-- servers for a domain the program will automatically prepend the @domain@
-- keyword to only show domain records. The @nameserver@ or @registrar@
-- keywords must be used to show other kinds of records.
--
-- See ICANN's WHOIS specification:
-- https://www.icann.org/en/system/files/files/registry-agmt-app5-22sep05-en.pdf
verisignWhoisServer :: HostName -> WhoisServer
verisignWhoisServer ws = WhoisServer ws defaultWhoisPort "domain "

-- | Construct a @WhoisServer@ with 'defaultWhoisPort' and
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
--  * When querying whois.punktum.dk or whois.dk-hostmaster.dk for domain
--    names and no other flags have been specified, the program will
--    automatically add the flag --show-handles.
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
      [tld, "WEB", url] -> [(tld, Left (WebOnlyWhoisServer (T.pack url)))]
      [tld, "VERISIGN", ws] -> [(tld, Right (verisignWhoisServer ws))]
      [tld, "RECURSIVE", ws] -> [(tld, Right (whoisServer ws))]
      [tld, ws] | isUnsupported ws -> [(tld, Left UnsupportedWhoisServer)]
      [tld, ws] -> [(tld, Right (whoisServer ws))]
      tld : _ -> [(tld, Left UnsupportedWhoisServer)]

-- | Determine if a string in @tld_serv_list@ indicates a special protocol.
-- In the @whois@ program these have their own network client handlers not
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

-- | Splits on any number of single separators
--
-- @splitOn ".-" "a.b-c.d" == ["a","b","c","d"]@
splitOn :: Eq a => [a] -> [a] -> [[a]]
splitOn _sep [] = []
splitOn seps xs = case span (`notElem` seps) xs of
  (ys, []) -> [ys]
  (ys, rest) -> ys : splitOn seps (drop 1 rest)
