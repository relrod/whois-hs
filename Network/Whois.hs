module Network.Whois (
  WhoisServer (..)
  , serverFor
  , whois
  , whois1
) where

import Control.Exception (bracket)
import Control.Monad (liftM2)
import Data.Char (toLower)
import qualified Data.ByteString.Char8 as BS
import Data.List (isInfixOf)
import Data.List.Split (splitOn)
import Network.Socket
  ( AddrInfo (..)
  , SocketType (Stream)
  , close
  , connect
  , defaultHints
  , getAddrInfo
  , socket
  )
import qualified Network.Socket.ByteString as NSB
import Network.URI (isIPv6address, isIPv4address)
import System.IO.Error (tryIOError)

data WhoisServer = WhoisServer {
  hostname :: String
  , port :: Int
  , query :: String
} deriving (Show, Eq)

-- | The default port on which to connect to whois servers
defaultPort :: Int
defaultPort = 43

-- | The default query to send to whois servers, followed by the domain name.
defaultQuery :: String
defaultQuery = ""

-- | Determines whether or not a given string is a valid IPv4 or IPv6 address.
isIpAddress :: String -> Bool
isIpAddress = liftM2 (||) isIPv4address isIPv6address

{-|
  Given an IP address or domain name, attempt to figure out which whois server
  to use. If we're given a domain name, this is (except in some special cases)
  usually \<tld\>.whois-servers.net. If we're given an IP address, we default to
  a transient server (ARIN), which can give us referral servers to try.

  > serverFor "192.0.2.123"            -- WhoisServer "whois.arin.net" 43 "n + "
-}
serverFor :: String -> Maybe WhoisServer
serverFor a
  | isIpAddress a     = server "whois.arin.net" "n + "
  | "." `isInfixOf` a = findServer
  | otherwise         = Nothing
  where
    tld = reverse . takeWhile (/= '.') $ reverse a
    findServer = case tld of
      "ly" -> server "whois.nic.ly" defaultQuery
      "gd" -> server "gd.whois-servers.net" defaultQuery -- answers directly
      "io" -> server "io.whois-servers.net" defaultQuery -- answers directly
      "de" -> server "whois.denic.de" "-T dn,ace "
      "so" -> server "whois.nic.so" defaultQuery
      "dk" -> server "whois.dk-hostmaster.dk" defaultQuery
      _    -> server (tld  ++ ".whois-servers.net") "domain "
    server h q = Just (WhoisServer h defaultPort q)

{-| Returns whois information from the top-level and referral servers. -}
whois :: String -> IO (Maybe String, Maybe String)
whois a = do
  m <- lookupVia $ serverFor a
  n <- lookupVia $ referralServer =<< m
  return (m, n)
      where
        lookupVia = maybe (return Nothing) (whois1 a)

{-| Returns whois information from a particular server. -}
{-| Returns whois information from a particular server.

Returns 'Nothing' if the server name cannot be resolved, no address can be
connected to, or the request fails while reading the response. -}
whois1 :: String -> WhoisServer -> IO (Maybe String)
whois1 a server = do
  resolved <- tryIOError $ getAddrInfo
    (Just defaultHints { addrSocketType = Stream })
    (Just $ hostname server)
    (Just $ show $ port server)
  case resolved of
    Left _ -> return Nothing
    Right addrs -> connectAny addrs
  where
    request = BS.pack $ query server ++ a ++ "\r\n"

    connectAny [] = return Nothing
    connectAny (addr:addrs) = do
      attempted <- tryIOError $ bracket
        (socket (addrFamily addr) (addrSocketType addr) (addrProtocol addr))
        close
        (\sock -> do
          connect sock (addrAddress addr)
          NSB.sendAll sock request
          receiveAll sock [])
      case attempted of
        Left _ -> connectAny addrs
        Right contents -> return $ Just $ BS.unpack contents

    receiveAll sock chunks = do
      chunk <- NSB.recv sock 4096
      if BS.null chunk
        then return $ BS.concat $ reverse chunks
        else receiveAll sock (chunk : chunks)

{-| Looks for a referral server in the response of a whois lookup. -}
getReferralServer :: String -> Maybe String
getReferralServer x =
    case filter (not . null) $ map afterColon $ filter isReferral $ crlfLines x of
      [] -> Nothing
      (r:_) -> Just r
  where
    crlfLines = map (takeWhile (/= '\r')) . lines
    isReferral m = any (`isInfixOf` map toLower m) ["referralserver: ", "whois server: "]
    afterColon y = splitOn ": " y !! 1

{-| Parse referral server into a WhoisServer. -}
parseReferralServer :: String -> Maybe WhoisServer
parseReferralServer = fromParts . splitOn ":" . removePrefix
    where
      fromParts [h]    = Just $ WhoisServer h defaultPort defaultQuery
      fromParts [h, p] = Just $ WhoisServer h (read p :: Int) defaultQuery
      fromParts _      = Nothing
      -- Drop the "whois://" prefix returned in ARIN's ReferralServer fields
      removePrefix = reverse . takeWhile (/= '/') . reverse

referralServer :: String -> Maybe WhoisServer
referralServer a = parseReferralServer =<< getReferralServer a
